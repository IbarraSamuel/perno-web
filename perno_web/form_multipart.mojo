"""URL-encoded forms (`Form[T]`) and streaming RFC 7578/2046 multipart (`Multipart`, `SpoolFile`, `UploadedFile`).

Delegates Sans-I/O multipart framing to `perno_http.spi.MultipartParser` and adds
async off-reactor disk spooling built on `perno.io.{File.create_unique_at, remove_file_at}`
(`O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, mode `0o600`, `SimProactor` VFS safe).
"""

from std.builtin.rebind import downcast, rebind_var
from std.collections import Array, List, Span
from std.memory import (
    ArcPointer,
    MaybeUninit,
    MutPointer,
    Pointer,
    forget_deinit,
)
from std.os import remove as _os_remove
from std.reflection import reflect
from std.ffi import external_call

from perno import IoError
from perno.bytes import Bytes, BytesMut, validate_utf8
from perno.spi import (
    File,
    Io,
    OpenOptions,
    Send,
    remove_file_at,
    rename,
    symlink_metadata,
)
from perno_http import (
    Body,
    BodyStream,
    HeaderId,
    HttpError,
    HttpErrorCode,
    StatusCode,
)
from perno_http.spi import (
    MULTIPART_DEFAULT_MAX_BYTES,
    MULTIPART_DEFAULT_MAX_FIELD_BYTES,
    MULTIPART_DEFAULT_MAX_PARTS,
    MULTIPART_DEFAULT_MAX_PART_HEADERS,
    MULTIPART_DEFAULT_MAX_PART_HEADER_BYTES,
    MultipartEvent,
    MultipartLimits,
    MultipartPartMeta,
    MultipartParser as _HttpMultipartParser,
    PartHeader,
    ascii_eq_ignore_case,
    parse_multipart_boundary as _http_parse_multipart_boundary,
    trim_ows,
    validate_multipart_boundary as _http_validate_multipart_boundary,
)
from perno_web._openapi_schema import OpenApiInput, RouteSchema, SchemaRegistry
from perno_web.error import Rejection, WebError, WebErrorCode
from perno_web.extract import (
    FromRequest,
    RequestParts,
    WebIo,
    _destroy_partial_extractor_struct,
    _is_optional_query_type,
    _none_optional_value,
    _parse_optional_scalar_value,
    _parse_scalar_value,
    check_content_length_and_collect,
    parse_decimal_int,
    percent_decode_span,
)


comptime FORM_DEFAULT_MAX_BYTES: Int = 2 * 1024 * 1024
comptime FORM_DEFAULT_MAX_FIELDS: Int = 1024
comptime MULTIPART_DEFAULT_MAX_DISK_BYTES: Int = 64 * 1024 * 1024
comptime MULTIPART_DEFAULT_MAX_OPEN_SPOOL_FILES: Int = 16


# ===-----------------------------------------------------------------------===#
# Shared ASCII / Media-Type Helpers
# ===-----------------------------------------------------------------------===#


def is_form_content_type(ct: Span[UInt8, _]) -> Bool:
    """Returns True iff the media type is `application/x-www-form-urlencoded`.
    """
    var semi = len(ct)
    for i in range(len(ct)):
        if ct[i] == UInt8(ord(";")):
            semi = i
            break
    var media = trim_ows(ct.unsafe_subspan(offset=0, length=semi))
    return ascii_eq_ignore_case(media, "application/x-www-form-urlencoded")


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


struct Form[T: Deinitable & Movable](
    Copyable where conforms_to(T, Copyable),
    Defaultable where conforms_to(T, Defaultable),
    Deinitable,
    FromRequest,
    Movable,
    OpenApiInput,
    Send where conforms_to(T, Send),
):
    """`FromRequest` extractor for `application/x-www-form-urlencoded` payloads via `reflect[T]` (without requiring `Defaultable`).
    """

    var value: Self.T

    @inline(.always)
    def __init__(out self) where conforms_to(Self.T, Defaultable):
        self.value = rebind_var[Self.T](downcast[Self.T, Defaultable]())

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

        var uninit = MaybeUninit[Self.T]()
        comptime count = reflect[Self.T].field_count()
        comptime names = reflect[Self.T].field_names()
        var seen = Array[Bool, count](fill=False)

        try:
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
                            comptime assert conforms_to(
                                FT, Deinitable
                            ) and conforms_to(
                                FT, Movable
                            ), "Form[T] fields must be Deinitable & Movable"
                            if k_dec.as_bytes() == fname.as_bytes():
                                comptime FieldT = downcast[
                                    FT, Deinitable & Movable
                                ]
                                var dst_ptr = MutPointer(
                                    to=reflect[Self.T].field_ref[idx](
                                        uninit.unsafe_ptr()[]
                                    )
                                ).unsafe_bitcast[FieldT]()
                                comptime if FT == List[String]:
                                    var v_dec = percent_decode_span(
                                        v_sp, True, WebErrorCode.INVALID_FORM
                                    )
                                    var list_ptr = dst_ptr.unsafe_bitcast[
                                        List[String]
                                    ]()
                                    if not seen[idx]:
                                        list_ptr.unsafe_write(List[String]())
                                        seen[idx] = True
                                    list_ptr[].append(v_dec^)
                                elif _is_optional_query_type[FT]():
                                    var parsed = _parse_optional_scalar_value[
                                        FieldT
                                    ](v_sp, True, WebErrorCode.INVALID_FORM)
                                    if seen[idx]:
                                        dst_ptr[] = parsed^
                                    else:
                                        dst_ptr.unsafe_write(parsed^)
                                        seen[idx] = True
                                else:
                                    var parsed = _parse_scalar_value[FieldT](
                                        v_sp, True, WebErrorCode.INVALID_FORM
                                    )
                                    if seen[idx]:
                                        dst_ptr[] = parsed^
                                    else:
                                        dst_ptr.unsafe_write(parsed^)
                                        seen[idx] = True
                    pos = amp + 1

            comptime for idx in range(count):
                comptime FT = reflect[Self.T].FieldAt[idx].T
                comptime if FT == List[String]:
                    if not seen[idx]:
                        var list_ptr = MutPointer(
                            to=reflect[Self.T].field_ref[idx](
                                uninit.unsafe_ptr()[]
                            )
                        ).unsafe_bitcast[List[String]]()
                        list_ptr.unsafe_write(List[String]())
                        seen[idx] = True
                elif _is_optional_query_type[FT]():
                    if not seen[idx]:
                        comptime FieldT = downcast[FT, Deinitable & Movable]
                        var dst_ptr = MutPointer(
                            to=reflect[Self.T].field_ref[idx](
                                uninit.unsafe_ptr()[]
                            )
                        ).unsafe_bitcast[FieldT]()
                        dst_ptr.unsafe_write(_none_optional_value[FieldT]())
                        seen[idx] = True
                else:
                    if not seen[idx]:
                        raise Rejection.bad_request(
                            "missing required form field",
                            WebErrorCode.INVALID_FORM,
                        )
        except rej:
            _destroy_partial_extractor_struct(uninit, seen)
            forget_deinit(uninit^)
            raise rej^

        var out = uninit.unsafe_ptr().unsafe_take_pointee()
        forget_deinit(uninit^)
        return Self(out^)

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        var s = reg.schema_for[Self.T]()
        route.set_request_body("application/x-www-form-urlencoded", s, True)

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
# MultipartConfig & Delegated Sans-I/O `perno_http.spi.MultipartParser`
# ===-----------------------------------------------------------------------===#


struct MultipartConfig(Copyable, Deinitable, Movable, Send):
    """Security caps & optional async disk-spool settings for `Multipart` / `MultipartParser`.
    """

    var max_body_bytes: Int
    var max_parts: Int
    var max_part_headers: Int
    var max_part_header_bytes: Int
    var max_field_bytes: Int
    var disk_spool_threshold: Int
    var spool_dir: Optional[String]
    var spool_dirfd: Int32
    var max_disk_bytes: Int
    var max_open_spool_files: Int

    def __init__(
        out self,
        max_body_bytes: Int = MULTIPART_DEFAULT_MAX_BYTES,
        max_parts: Int = MULTIPART_DEFAULT_MAX_PARTS,
        max_part_headers: Int = MULTIPART_DEFAULT_MAX_PART_HEADERS,
        max_part_header_bytes: Int = MULTIPART_DEFAULT_MAX_PART_HEADER_BYTES,
        max_field_bytes: Int = MULTIPART_DEFAULT_MAX_FIELD_BYTES,
        *,
        disk_spool_threshold: Int = 0,
        var spool_dir: Optional[String] = None,
        spool_dirfd: Int32 = -1,
        max_disk_bytes: Int = MULTIPART_DEFAULT_MAX_DISK_BYTES,
        max_open_spool_files: Int = MULTIPART_DEFAULT_MAX_OPEN_SPOOL_FILES,
    ):
        self.max_body_bytes = max_body_bytes
        self.max_parts = max_parts
        self.max_part_headers = max_part_headers
        self.max_part_header_bytes = max_part_header_bytes
        self.max_field_bytes = max_field_bytes
        self.disk_spool_threshold = disk_spool_threshold
        self.spool_dir = spool_dir^
        self.spool_dirfd = spool_dirfd
        self.max_disk_bytes = max_disk_bytes
        self.max_open_spool_files = max_open_spool_files

    def __init__(out self, *, copy: Self):
        self.max_body_bytes = copy.max_body_bytes
        self.max_parts = copy.max_parts
        self.max_part_headers = copy.max_part_headers
        self.max_part_header_bytes = copy.max_part_header_bytes
        self.max_field_bytes = copy.max_field_bytes
        self.disk_spool_threshold = copy.disk_spool_threshold
        self.spool_dir = copy.spool_dir.copy()
        self.spool_dirfd = copy.spool_dirfd
        self.max_disk_bytes = copy.max_disk_bytes
        self.max_open_spool_files = copy.max_open_spool_files

    @inline(.always)
    def to_http_limits(self) -> MultipartLimits:
        return MultipartLimits(
            max_body_bytes=self.max_body_bytes,
            max_parts=self.max_parts,
            max_part_headers=self.max_part_headers,
            max_part_header_bytes=self.max_part_header_bytes,
            max_field_bytes=self.max_field_bytes,
        )

    @inline(.always)
    def spooling_enabled(self) -> Bool:
        return self.disk_spool_threshold > 0 and (
            Bool(self.spool_dir) or self.spool_dirfd >= 0
        )


@inline(.always)
def _mp_http_err_to_rejection(err: HttpError) -> Rejection:
    if err.code == HttpErrorCode.BODY_TOO_LARGE:
        return Rejection.payload_too_large(err.message)
    return Rejection.bad_request(err.message, WebErrorCode.INVALID_MULTIPART)


def validate_multipart_boundary(b: Span[UInt8, _]) raises Rejection:
    """Validates RFC 2046 Section 5.1.1 boundary via `perno_http.spi`."""
    try:
        _http_validate_multipart_boundary(b)
    except err:
        raise Rejection.bad_request(err.message, WebErrorCode.INVALID_MULTIPART)


def parse_multipart_boundary(ct: Span[UInt8, _]) raises Rejection -> String:
    """Validates `multipart/form-data; boundary=...` and extracts the RFC 2046 boundary.
    """
    var semi = len(ct)
    for i in range(len(ct)):
        if ct[i] == UInt8(ord(";")):
            semi = i
            break
    var media = trim_ows(ct.unsafe_subspan(offset=0, length=semi))
    if not ascii_eq_ignore_case(media, "multipart/form-data"):
        raise Rejection.unsupported_media_type(
            "expected Content-Type: multipart/form-data"
        )
    try:
        return _http_parse_multipart_boundary(ct)
    except err:
        raise Rejection.bad_request(err.message, WebErrorCode.INVALID_MULTIPART)


struct MultipartParser(Deinitable, Movable):
    """Streaming incremental RFC 2046/7578 multipart parser delegating to `perno_http.spi.MultipartParser`.
    """

    var config: MultipartConfig
    var _inner: _HttpMultipartParser

    def __init__(
        out self,
        boundary: StringSpan,
        config: MultipartConfig = MultipartConfig(),
    ) raises Rejection:
        self.config = config.copy()
        try:
            self._inner = _HttpMultipartParser(
                boundary, config.to_http_limits()
            )
        except err:
            raise _mp_http_err_to_rejection(err)

    def __init__(out self, *, deinit move: Self):
        self.config = move.config^
        self._inner = move._inner^

    @inline(.always)
    def is_finished(self) -> Bool:
        return self._inner.is_finished()

    @inline(.always)
    def eof_seen(self) -> Bool:
        return self._inner.eof_seen()

    @inline(.always)
    def feed(mut self, chunk: Span[UInt8, _]) raises Rejection:
        try:
            self._inner.feed(chunk)
        except err:
            raise _mp_http_err_to_rejection(err)

    @inline(.always)
    def finish_eof(mut self):
        self._inner.finish_eof()

    @inline(.always)
    def next_event(mut self) raises Rejection -> MultipartEvent:
        try:
            return self._inner.next_event()
        except err:
            raise _mp_http_err_to_rejection(err)


# ===-----------------------------------------------------------------------===#
# SpoolFile (Async Off-Reactor TOCTOU-Free Disk Spooling + Explicit Cleanup)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _current_thread_id() -> UInt64:
    return external_call["pthread_self", UInt64]()


struct _SpoolOrphanBox(Deinitable, not Movable):
    """Shard-affine cleanup context allowing `SpoolFile.__deinit__` to asynchronously close and unlink orphaned temp files even after `Multipart` is dropped.
    """

    var io: WebIo
    var owner_tid: UInt64

    def __init__(out self, io: WebIo):
        self.io = io.copy()
        self.owner_tid = _current_thread_id()


struct SpoolFile(Deinitable, Movable, Send):
    """Movable async disk-spooled file created with `O_CREAT | O_EXCL | O_NOFOLLOW` (`0o600`).

    Callers should invoke `async_cleanup(io)` or `persist_to(io, dst)` explicitly;
    if dropped early on a handler error path, `SpoolFile.__deinit__` transfers
    unclosed handles to its owning `Multipart` for async close + unlink (and
    unlinks real-FS orphans directly if `Multipart` was already dropped).
    """

    var _file: Optional[File]
    var _dir_file: Optional[File]
    var _dirfd: Int32
    var rel_name: String
    var spool_dir: Optional[String]
    var size: Int64
    var _persisted: Bool
    var _cleaned: Bool
    var _orphan_box: Optional[ArcPointer[_SpoolOrphanBox]]

    @doc_hidden
    def __init__(
        out self,
        var file: File,
        dirfd: Int32,
        var rel_name: String,
        size: Int64 = 0,
        var dir_file: Optional[File] = None,
        var spool_dir: Optional[String] = None,
        var orphan_box: Optional[ArcPointer[_SpoolOrphanBox]] = None,
    ):
        self._file = Optional(file^)
        self._dir_file = dir_file^
        self._dirfd = dirfd
        self.rel_name = rel_name^
        self.spool_dir = spool_dir^
        self.size = size
        self._persisted = False
        self._cleaned = False
        self._orphan_box = orphan_box^

    def __init__(out self, *, deinit move: Self):
        self._file = move._file^
        self._dir_file = move._dir_file^
        self._dirfd = move._dirfd
        self.rel_name = move.rel_name^
        self.spool_dir = move.spool_dir^
        self.size = move.size
        self._persisted = move._persisted
        self._cleaned = move._cleaned
        self._orphan_box = move._orphan_box^

    def __deinit__(deinit self):
        if self._cleaned:
            _ = self._file^
            _ = self._dir_file^
            return
        var cleaned_via_io = False
        if case .some(ref box_arc) = self._orphan_box:
            ref box = box_arc[]
            if box.owner_tid == _current_thread_id():
                var wio = box.io.copy()
                if self._file:
                    var f = self._file.unsafe_take()
                    try:
                        f^.close(wio)
                    except:
                        pass
                if (
                    not self._persisted
                    and self._dirfd >= 0
                    and self.rel_name.byte_length() > 0
                ):
                    try:
                        remove_file_at(wio, self._dirfd, self.rel_name)
                    except:
                        pass
                if self._dir_file:
                    var df = self._dir_file.unsafe_take()
                    try:
                        df^.close(wio)
                    except:
                        pass
                cleaned_via_io = True
        if (
            not cleaned_via_io
            and not self._persisted
            and self.rel_name.byte_length() > 0
        ):
            if case .some(ref sdir) = self.spool_dir:
                try:
                    _os_remove(String(sdir, "/", self.rel_name))
                except:
                    pass
        _ = self._file^
        _ = self._dir_file^

    @inline(.always)
    def is_cleaned(self) -> Bool:
        return self._cleaned

    @inline(.always)
    def is_persisted(self) -> Bool:
        return self._persisted

    def read_at[
        I: Io
    ](
        mut self, mut io: I, offset: UInt64, buf: Span[mut=True, UInt8, _]
    ) raises WebError -> Int:
        """Reads spooled bytes asynchronously from `offset` off-reactor."""
        if not self._file or self._cleaned:
            raise WebError.simple(
                WebErrorCode.IO, "spool file is already closed"
            )
        try:
            return self._file.unsafe_value().read_at(io, Int64(offset), buf)
        except err:
            raise WebError.from_io_error(err, "spool file read_at failed")

    def read_all[
        I: Io
    ](
        mut self, mut io: I, max_bytes: Int = MULTIPART_DEFAULT_MAX_DISK_BYTES
    ) raises WebError -> Bytes:
        """Reads the entire spooled file asynchronously (bounded by `max_bytes`).
        """
        if not self._file or self._cleaned:
            raise WebError.simple(
                WebErrorCode.IO, "spool file is already closed"
            )
        if self.size > Int64(max_bytes):
            raise WebError.simple(
                WebErrorCode.DISK_SPOOL_LIMIT,
                "spool file exceeds read_all max_bytes",
            )
        var cap = Int(self.size) if self.size > 0 else 0
        var out = BytesMut(capacity=cap)
        var chunk = List[UInt8](capacity=16384)
        chunk.resize(16384, UInt8(0))
        var offset: UInt64 = 0
        while True:
            var n = self.read_at(io, offset, Span(chunk))
            if n <= 0:
                break
            if len(out) + n > max_bytes:
                raise WebError.simple(
                    WebErrorCode.DISK_SPOOL_LIMIT,
                    "spool file exceeds read_all max_bytes",
                )
            out.extend(Span(chunk).unsafe_subspan(offset=0, length=n))
            offset += UInt64(n)
        return out^.freeze()

    def persist_to[
        I: Io
    ](
        mut self,
        mut io: I,
        dst_path: StringSpan,
        *,
        overwrite: Bool = False,
    ) raises WebError:
        """Persists the spooled file to `dst_path` off-reactor with consistent `overwrite` semantics across same-FS and cross-FS paths.
        """
        if not self._file or self._cleaned:
            raise WebError.simple(
                WebErrorCode.IO, "spool file is already closed"
            )
        var dst_str = String(dst_path)
        if not overwrite:
            var dst_exists: Bool
            try:
                _ = symlink_metadata(io, dst_str)
                dst_exists = True
            except:
                dst_exists = False
            if dst_exists:
                raise WebError.from_io_error(
                    IoError.EXIST,
                    "destination already exists for persist_to",
                )

        var renamed = False
        if case .some(ref sdir) = self.spool_dir:
            var src_path = String(sdir, "/", self.rel_name)
            try:
                rename(io, src_path, dst_str)
                renamed = True
            except:
                renamed = False

        if not renamed:
            # Cross-device or dirfd-only fallback: async copy to dst_path + unlink temp.
            var opts = OpenOptions.write_create().with_mode(
                0o600
            ) if overwrite else OpenOptions.create_new(0o600)
            var dst_file: File
            try:
                dst_file = File.open_async(io, dst_str, opts)
            except err:
                raise WebError.from_io_error(
                    err, "failed to create destination file for persist_to"
                )
            var buf = List[UInt8](capacity=16384)
            buf.resize(16384, UInt8(0))
            var offset: UInt64 = 0
            try:
                while True:
                    var n = self._file.unsafe_value().read_at(
                        io, Int64(offset), Span(buf)
                    )
                    if n <= 0:
                        break
                    _ = dst_file.write_all_at(
                        io,
                        Int64(offset),
                        Span(buf).unsafe_subspan(offset=0, length=n),
                    )
                    offset += UInt64(n)
            except err:
                try:
                    dst_file^.close(io)
                except:
                    pass
                raise WebError.from_io_error(
                    err, "failed to copy spooled file to destination"
                )
            try:
                dst_file^.close(io)
            except err:
                raise WebError.from_io_error(
                    err, "failed to close destination file for persist_to"
                )
            # Temp file still needs unlink since we copied instead of renaming.
            self._persisted = False
            self.async_cleanup(io)
            self._persisted = True
            return

        self._persisted = True
        self.async_cleanup(io)

    def async_cleanup[I: Io](mut self, mut io: I):
        """Explicitly closes the FD and unlinks via `remove_file_at(dirfd, rel_name)` (idempotent).
        """
        if self._cleaned:
            return
        self._cleaned = True
        if self._file:
            var f = self._file.unsafe_take()
            try:
                f^.close(io)
            except:
                pass
        if (
            not self._persisted
            and self._dirfd >= 0
            and self.rel_name.byte_length() > 0
        ):
            try:
                remove_file_at(io, self._dirfd, self.rel_name)
            except:
                pass
        if self._dir_file:
            var df = self._dir_file.unsafe_take()
            try:
                df^.close(io)
            except:
                pass
        self._dirfd = -1


# ===-----------------------------------------------------------------------===#
# UploadedFile, MultipartField & Multipart (`FromRequest`)
# ===-----------------------------------------------------------------------===#


struct UploadedFile(Defaultable, Deinitable, Movable, Send):
    """Materialized uploaded file from a `Multipart` part (in-memory `Bytes` or async `SpoolFile`).
    """

    var name: String
    var filename: Optional[String]
    var content_type: Optional[String]
    var data: Bytes
    var spool: Optional[SpoolFile]

    @inline(.always)
    def __init__(out self):
        self.name = String()
        self.filename = None
        self.content_type = None
        self.data = Bytes()
        self.spool = None

    def __init__(
        out self,
        var name: String,
        var filename: Optional[String] = None,
        var content_type: Optional[String] = None,
        var data: Bytes = Bytes(),
        var spool: Optional[SpoolFile] = None,
    ):
        self.name = name^
        self.filename = filename^
        self.content_type = content_type^
        self.data = data^
        self.spool = spool^

    def __init__(out self, *, deinit move: Self):
        self.name = move.name^
        self.filename = move.filename^
        self.content_type = move.content_type^
        self.data = move.data^
        self.spool = move.spool^

    @inline(.always)
    def is_spooled(self) -> Bool:
        return Bool(self.spool)

    @inline(.always)
    def size(self) -> Int64:
        if case .some(ref sf) = self.spool:
            return sf.size
        return Int64(len(self.data))

    def read_at[
        I: Io
    ](
        mut self, mut io: I, offset: UInt64, buf: Span[mut=True, UInt8, _]
    ) raises WebError -> Int:
        if self.spool:
            return self.spool.unsafe_value().read_at(io, offset, buf)
        var sp = self.data.as_span()
        var off = Int(offset)
        if off >= len(sp):
            return 0
        var avail = len(sp) - off
        var n = len(buf) if len(buf) < avail else avail
        for i in range(n):
            buf[i] = sp[off + i]
        return n

    def read_all[
        I: Io
    ](
        mut self, mut io: I, max_bytes: Int = MULTIPART_DEFAULT_MAX_DISK_BYTES
    ) raises WebError -> Bytes:
        if self.spool:
            return self.spool.unsafe_value().read_all(io, max_bytes=max_bytes)
        if len(self.data) > max_bytes:
            raise WebError.simple(
                WebErrorCode.DISK_SPOOL_LIMIT, "uploaded file exceeds max_bytes"
            )
        return self.data.copy()

    def persist_to[
        I: Io
    ](
        mut self,
        mut io: I,
        dst_path: StringSpan,
        *,
        overwrite: Bool = False,
    ) raises WebError:
        if self.spool:
            self.spool.value().persist_to(io, dst_path, overwrite=overwrite)
            return
        var opts = OpenOptions.write_create().with_mode(
            0o600
        ) if overwrite else OpenOptions.create_new(0o600)
        var f: File
        try:
            f = File.open_async(io, String(dst_path), opts)
        except err:
            raise WebError.from_io_error(
                err, "failed to create destination file for persist_to"
            )
        try:
            if len(self.data) > 0:
                _ = f.write_all_at(io, Int64(0), self.data.as_span())
        except err:
            try:
                f^.close(io)
            except:
                pass
            raise WebError.from_io_error(
                err, "failed to write uploaded file to destination"
            )
        try:
            f^.close(io)
        except err:
            raise WebError.from_io_error(
                err, "failed to close destination file for persist_to"
            )

    def async_cleanup[I: Io](mut self, mut io: I):
        """Explicitly cleans up any underlying `SpoolFile` asynchronously."""
        if self.spool:
            self.spool.value().async_cleanup(io)


struct MultipartField[origin: MutOrigin](Deinitable, Movable):
    """Streaming view over a single multipart part (`read_chunk()`, `bytes()`, `text()`, `into_uploaded_file()`).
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
        if self._eof:
            return None
        var chunk = self._mp[]._read_active_part_chunk()
        if not chunk:
            self._eof = True
        return chunk^

    def bytes(mut self) raises Rejection -> Bytes:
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
        """Materializes this part into memory or spills to an async `SpoolFile` past `disk_spool_threshold`.
        """
        var s = self^
        ref cfg = s._mp[]._parser.config
        if not cfg.spooling_enabled():
            var data = s.bytes()
            return UploadedFile(
                name=s.meta.name,
                filename=s.meta.filename.copy(),
                content_type=s.meta.content_type.copy(),
                data=data^,
            )

        var threshold = cfg.disk_spool_threshold
        var max_disk = cfg.max_disk_bytes
        var max_files = cfg.max_open_spool_files
        var mem = BytesMut()
        var spool_opt: Optional[SpoolFile] = None
        var write_off: UInt64 = 0

        try:
            while True:
                var chunk_opt = s.read_chunk()
                if not chunk_opt:
                    break
                var chunk = chunk_opt.unsafe_take()
                var csp = chunk.as_span()
                if len(csp) == 0:
                    continue

                if not spool_opt:
                    if len(mem) + len(csp) <= threshold:
                        mem.extend(csp)
                        continue
                    # Exceeded disk_spool_threshold: transition to async SpoolFile.
                    if s._mp[]._open_spool_files >= max_files:
                        raise Rejection.payload_too_large(
                            "multipart exceeds max_open_spool_files",
                            WebErrorCode.DISK_SPOOL_LIMIT,
                        )
                    var needed = len(mem) + len(csp)
                    if s._mp[]._total_disk_bytes + needed > max_disk:
                        raise Rejection.payload_too_large(
                            "multipart exceeds max_disk_bytes",
                            WebErrorCode.DISK_SPOOL_LIMIT,
                        )
                    var sf = s._mp[]._create_spool_file()
                    s._mp[]._open_spool_files += 1
                    spool_opt = Optional(sf^)
                    if len(mem) > 0:
                        var msp = mem.as_span()
                        try:
                            _ = (
                                spool_opt.unsafe_value()
                                ._file.unsafe_value()
                                .write_all_at(s._mp[]._io, Int64(0), msp)
                            )
                        except err:
                            raise Rejection.from_web_error(
                                WebError.from_io_error(
                                    err, "multipart spool write failed"
                                )
                            )
                        write_off = UInt64(len(msp))
                        spool_opt.unsafe_value().size = Int64(write_off)
                        s._mp[]._total_disk_bytes += len(msp)
                        mem.clear()

                # Already spooled to disk: check disk quota and write chunk off-reactor.
                if s._mp[]._total_disk_bytes + len(csp) > max_disk:
                    raise Rejection.payload_too_large(
                        "multipart exceeds max_disk_bytes",
                        WebErrorCode.DISK_SPOOL_LIMIT,
                    )
                try:
                    _ = (
                        spool_opt.unsafe_value()
                        ._file.unsafe_value()
                        .write_all_at(s._mp[]._io, Int64(write_off), csp)
                    )
                except err:
                    raise Rejection.from_web_error(
                        WebError.from_io_error(
                            err, "multipart spool write failed"
                        )
                    )
                write_off += UInt64(len(csp))
                spool_opt.unsafe_value().size = Int64(write_off)
                s._mp[]._total_disk_bytes += len(csp)
        except rej:
            # Explicit async_cleanup(io) on EVERY error / disconnect / quota breach!
            if spool_opt:
                spool_opt.unsafe_value().async_cleanup(s._mp[]._io)
            s._mp[].async_cleanup()
            raise rej^

        if spool_opt:
            return UploadedFile(
                name=s.meta.name,
                filename=s.meta.filename.copy(),
                content_type=s.meta.content_type.copy(),
                data=Bytes(),
                spool=spool_opt^,
            )
        var data = mem^.freeze() if len(mem) > 0 else Bytes()
        return UploadedFile(
            name=s.meta.name,
            filename=s.meta.filename.copy(),
            content_type=s.meta.content_type.copy(),
            data=data^,
        )


struct Multipart(Deinitable, FromRequest, Movable, OpenApiInput):
    """Streaming `FromRequest` extractor for `multipart/form-data` bodies with optional async disk spooling.
    """

    var _io: WebIo
    var _stream: BodyStream
    var _parser: MultipartParser
    var _in_part: Bool
    var _finished: Bool
    var _aborted: Bool
    var _total_disk_bytes: Int
    var _open_spool_files: Int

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
        self._total_disk_bytes = 0
        self._open_spool_files = 0

    def __init__(out self, *, deinit move: Self):
        self._io = move._io.copy()
        self._stream = move._stream^
        self._parser = move._parser^
        self._in_part = move._in_part
        self._finished = move._finished
        self._aborted = move._aborted
        self._total_disk_bytes = move._total_disk_bytes
        self._open_spool_files = move._open_spool_files

    def _create_spool_file(mut self) raises Rejection -> SpoolFile:
        ref cfg = self._parser.config
        var owned_dir: Optional[File] = None
        var dirfd = cfg.spool_dirfd
        if dirfd < 0:
            guard case .some(ref sdir) = cfg.spool_dir else:
                raise Rejection.internal("multipart spool_dir not configured")
            try:
                var df = File.open_dir(self._io, sdir, no_follow=True)
                dirfd = df.fd
                owned_dir = Optional(df^)
            except err:
                raise Rejection.from_web_error(
                    WebError.from_io_error(
                        err, "failed to open multipart spool directory"
                    )
                )
        try:
            var f, rel = File.create_unique_at(
                self._io, dirfd, prefix="perno_spool_", mode=0o600
            )
            var io_copy = self._io.copy()

            def _mk_box() {io_copy} -> _SpoolOrphanBox:
                return _SpoolOrphanBox(io_copy)

            var box_arc = ArcPointer(init_with=_mk_box)
            return SpoolFile(
                f^,
                dirfd,
                rel^,
                size=0,
                dir_file=owned_dir^,
                spool_dir=cfg.spool_dir.copy(),
                orphan_box=Optional(box_arc^),
            )
        except err:
            if owned_dir:
                var df = owned_dir.unsafe_take()
                try:
                    df^.close(self._io)
                except:
                    pass
            raise Rejection.from_web_error(
                WebError.from_io_error(
                    err, "failed to create unique multipart spool file"
                )
            )

    def async_cleanup(mut self):
        """Aborts any remaining unread stream cleanly."""
        if not self._aborted and not self._finished:
            self._aborted = True
            self._stream.abort()

    def collect_files(mut self) raises Rejection -> List[UploadedFile]:
        """Collects all remaining parts as `UploadedFile`s, explicitly cleaning up ALL spooled files on any error/disconnect.
        """
        var files = List[UploadedFile]()
        try:
            while True:
                var field_opt = self.next_field()
                if not field_opt:
                    break
                var uf = field_opt.unsafe_take().into_uploaded_file()
                files.append(uf^)
        except rej:
            for i in range(len(files)):
                files[i].async_cleanup(self._io)
            self.async_cleanup()
            raise rej^
        return files^

    def _pump_feed(mut self) raises Rejection:
        if self._parser.eof_seen():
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
            self._pump_feed()

    def next_field(
        mut self,
    ) raises Rejection -> Optional[MultipartField[origin_of(self)]]:
        """Advances to the next multipart field/file without buffering prior parts in memory.
        """
        if self._aborted or self._finished:
            return None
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

        var eff_config = config.copy()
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
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.set_request_body("multipart/form-data", '{"type":"object"}', True)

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
