"""HTTP response/request compression (`CompressionLayer`, `DecompressionLayer`) backed by `perno_compress`.

Supports `zstd` (default level 3), `br` (default quality 4), `gzip`, and
`deflate` (`zlib`) with `Cache-Control: no-transform` + `NoCompression` BREACH
opt-outs, streaming `Body.Stream` compression over `BodyChannel`, `Vary` + weak
`ETag` handling, and incremental anti-bomb decompression protection.
"""

from std.builtin.rebind import downcast, rebind_var
from std.collections import List, Span
from std.memory import Pointer

from perno import LocalRc, StopToken
from perno.bytes import Bytes, BytesMut
from perno.service import Layer, Service
from perno.spi import Io, Send, Sync
from perno_http import (
    Body,
    BodyChannel,
    BodyStream,
    HeaderId,
    HeaderMap,
    HttpError,
    Method,
    Request,
    Response,
    StatusCode,
)
from perno_http.spi import (
    BodySender,
    ascii_eq_ignore_case,
    trim_ows,
    weaken_etag,
)
from perno_compress import (
    BrotliDecoder,
    BrotliEncoder,
    CompressError,
    CompressErrorCode,
    CompressionConfig,
    ContentEncoding,
    DecompressionLimits as CompressDecompressionLimits,
    DeflateDecoder as _CompressDeflateDecoder,
    DeflateEncoder,
    GzipDecoder as _CompressGzipDecoder,
    GzipEncoder,
    StreamDecoder,
    StreamEncoder,
    ZlibDecoder as _CompressZlibDecoder,
    ZlibEncoder,
    ZstdDecoder,
    ZstdEncoder,
    compress,
    decompress,
    has_no_transform,
    is_compressible_content_type,
    negotiate_content_encoding,
    parse_content_encodings,
)
from perno_compress.spi import (
    BROTLI_DEFAULT_LGWIN,
    BROTLI_DEFAULT_QUALITY,
    DEFLATE_DEFAULT_LEVEL,
    ZSTD_DEFAULT_LEVEL,
    Adler32,
    Crc32,
    adler32,
    adler32_update,
    crc32,
    crc32_update,
)
from perno_web._task_box import spawn_tracked_task
from perno_web.error import Rejection, WebErrorCode
from perno_web.extract import ShardStreamTracker, WebIo, parse_decimal_int
from perno_web.metrics import MetricsRegistry
from perno_web.response import (
    BodyLimitAware,
    _DeferHeadBodyStrip,
    _PendingHeadBodyStrip,
)


# ===-----------------------------------------------------------------------===#
# BREACH Per-Route Opt-Out Marker
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct NoCompression(
    Copyable, Defaultable, Movable, Send, Sync, TrivialRegisterPassable
):
    """Marker inserted into `Request.extensions` or `Response.extensions` to disable response compression (BREACH defense).
    """

    var _tag: UInt8

    @inline(.always)
    def __init__(out self):
        self._tag = 1


# ===-----------------------------------------------------------------------===#
# DecompressionLimits & Error Mapping (v0.1 + v0.2 Compatible)
# ===-----------------------------------------------------------------------===#


struct DecompressionLimits(
    Copyable,
    Defaultable,
    Equatable,
    Movable,
    Send,
    Sync,
    TrivialRegisterPassable,
):
    """Incremental decompression-bomb protection limits for `DecompressionLayer` and decoders.
    """

    var max_compressed_bytes: Int
    var max_decompressed_bytes: Int
    var max_expansion_ratio: Int
    var min_ratio_exempt_bytes: Int
    var max_encoding_layers: Int

    @inline(.always)
    def __init__(
        out self,
        max_compressed_bytes: Int = 16 * 1024 * 1024,
        max_decompressed_bytes: Int = 16 * 1024 * 1024,
        max_expansion_ratio: Int = 100,
        min_ratio_exempt_bytes: Int = 4096,
        max_encoding_layers: Int = 2,
    ):
        self.max_compressed_bytes = max_compressed_bytes
        self.max_decompressed_bytes = max_decompressed_bytes
        self.max_expansion_ratio = max_expansion_ratio
        self.min_ratio_exempt_bytes = min_ratio_exempt_bytes
        self.max_encoding_layers = max_encoding_layers

    @inline(.always)
    def to_compress_limits(self) -> CompressDecompressionLimits:
        return CompressDecompressionLimits(
            max_compressed_bytes=self.max_compressed_bytes,
            max_output_bytes=self.max_decompressed_bytes,
            max_expansion_ratio=self.max_expansion_ratio,
            ratio_floor_bytes=self.min_ratio_exempt_bytes,
            max_encoding_layers=self.max_encoding_layers,
        )

    @staticmethod
    @inline(.always)
    def from_compress_limits(lim: CompressDecompressionLimits) -> Self:
        return Self(
            max_compressed_bytes=lim.max_compressed_bytes,
            max_decompressed_bytes=lim.max_output_bytes,
            max_expansion_ratio=lim.max_expansion_ratio,
            min_ratio_exempt_bytes=lim.ratio_floor_bytes,
            max_encoding_layers=lim.max_encoding_layers,
        )


@inline(.always)
def _reject_bomb() -> Rejection:
    return Rejection.payload_too_large(
        "decompressed payload exceeds limit",
        WebErrorCode.DECOMPRESSION_LIMIT,
    )


@inline(.always)
def _compress_error_to_rejection(err: CompressError) -> Rejection:
    if err.is_limit_error():
        return _reject_bomb()
    if (
        err.code == CompressErrorCode.TOO_MANY_LAYERS
        or err.code == CompressErrorCode.CODEC_UNAVAILABLE
    ):
        return Rejection.unsupported_media_type(err.message)
    if err.code == CompressErrorCode.CORRUPT_DATA:
        return Rejection.bad_request(
            err.message, WebErrorCode.CORRUPT_COMPRESSED_BODY
        )
    return Rejection.bad_request(err.message)


# ===-----------------------------------------------------------------------===#
# Backwards-Compatible v0.1 Static Decoder Wrappers (Backed by `perno_compress`)
# ===-----------------------------------------------------------------------===#


struct DeflateDecoder:
    """RFC 1951 raw DEFLATE decoder delegating to `perno_compress.DeflateDecoder`.
    """

    @staticmethod
    def decode(
        data: Span[UInt8, _],
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises Rejection -> Bytes:
        try:
            var out, _ = _CompressDeflateDecoder.decode_with_consumed(
                data,
                limits.to_compress_limits(),
                compressed_basis=compressed_basis,
            )
            return out^
        except err:
            raise _compress_error_to_rejection(err)


struct GzipDecoder:
    """RFC 1952 gzip decoder delegating to `perno_compress.GzipDecoder`."""

    @staticmethod
    def decode(
        data: Span[UInt8, _],
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises Rejection -> Bytes:
        try:
            return _CompressGzipDecoder.decode(
                data,
                limits.to_compress_limits(),
                compressed_basis=compressed_basis,
            )
        except err:
            raise _compress_error_to_rejection(err)


struct ZlibDecoder:
    """RFC 1950 zlib (`deflate`) decoder delegating to `perno_compress.ZlibDecoder`.
    """

    @staticmethod
    def decode(
        data: Span[UInt8, _],
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises Rejection -> Bytes:
        try:
            return _CompressZlibDecoder.decode(
                data,
                limits.to_compress_limits(),
                compressed_basis=compressed_basis,
            )
        except err:
            raise _compress_error_to_rejection(err)


# ===-----------------------------------------------------------------------===#
# Header & Utility Helpers
# ===-----------------------------------------------------------------------===#


def _write_uint_bytes(val: Int) -> Bytes:
    if val <= 0:
        return Bytes.from_static("0")
    var tmp = List[UInt8](capacity=24)
    var v = val
    while v > 0:
        tmp.append(UInt8(ord("0") + (v % 10)))
        v //= 10
    var bm = BytesMut(capacity=len(tmp))
    var idx = len(tmp) - 1
    while idx >= 0:
        bm.push(tmp[idx])
        idx -= 1
    return bm^.freeze()


def _append_vary_accept_encoding(mut headers: HeaderMap):
    var existing = List[Bytes]()
    headers.get_all_into(HeaderId.VARY, existing)
    for i in range(len(existing)):
        var sp = existing[i].as_span()
        var n = len(sp)
        var pos = 0
        while pos <= n:
            var comma = pos
            while comma < n and sp[comma] != UInt8(ord(",")):
                comma += 1
            var tok = trim_ows(
                sp.unsafe_subspan(offset=pos, length=comma - pos)
            )
            if (len(tok) == 1 and tok[0] == UInt8(ord("*"))) or (
                ascii_eq_ignore_case(tok, "accept-encoding")
            ):
                return
            pos = comma + 1
    headers.append_validated(
        HeaderId.VARY, Bytes(), Bytes.from_static("Accept-Encoding")
    )


def _weaken_etag(mut headers: HeaderMap):
    if case .some(etag_sp) = headers.get_span(HeaderId.ETAG):
        var weak = weaken_etag(etag_sp)
        _ = headers.remove(HeaderId.ETAG)
        headers.append_validated(HeaderId.ETAG, Bytes(), weak^)


# ===-----------------------------------------------------------------------===#
# Shard-Local Streaming Producer Buffer Pool (`BytesMut(16384)` Reuse)
# ===-----------------------------------------------------------------------===#


struct _CompStreamBufPool(Deinitable, Movable):
    """Shard-local pool of reusable 16 KiB `BytesMut` slabs for streaming compression.

    Avoids per-stream and per-chunk 16 KiB heap allocations in
    `_compress_stream_producer` and `_compress_stream_eager` by reclaiming
    slabs in place via `BytesMut.reclaim_if_unique()` once downstream consumers
    drop frozen chunks. Slabs that grow past `max_retained_bytes` are dropped on
    release rather than pinned indefinitely.
    """

    comptime DEFAULT_SLAB_SIZE: Int = 16384
    comptime DEFAULT_MAX_SLABS: Int = 8
    comptime DEFAULT_MAX_RETAINED_BYTES: Int = 65536
    comptime MIN_SPARE_BYTES: Int = 4096

    var slabs: List[BytesMut]
    var slab_size: Int
    var max_slabs: Int
    var max_retained_bytes: Int
    var reuse_count: UInt64
    var alloc_count: UInt64

    def __init__(
        out self,
        *,
        slab_size: Int = Self.DEFAULT_SLAB_SIZE,
        max_slabs: Int = Self.DEFAULT_MAX_SLABS,
        max_retained_bytes: Int = Self.DEFAULT_MAX_RETAINED_BYTES,
    ):
        var sz = slab_size if slab_size >= 1024 else 1024
        var cap = max_slabs if max_slabs >= 1 else 1
        self.slabs = List[BytesMut](capacity=cap)
        self.slab_size = sz
        self.max_slabs = cap
        self.max_retained_bytes = (
            max_retained_bytes if max_retained_bytes >= sz else sz
        )
        self.reuse_count = UInt64(0)
        self.alloc_count = UInt64(0)

    @inline(.always)
    def pooled_len(self) -> Int:
        return len(self.slabs)

    def acquire(mut self, min_spare: Int = Self.MIN_SPARE_BYTES) -> BytesMut:
        """Checks out a slab with at least `min_spare` writable bytes, reusing a pooled slab when available.
        """
        var need = min_spare if min_spare > 0 else 1
        for i in range(len(self.slabs)):
            self.slabs[i].clear()
            _ = self.slabs[i].reclaim_if_unique()
            if self.slabs[i].spare_capacity() >= need:
                var last = len(self.slabs) - 1
                if i != last:
                    self.slabs.swap_elements(i, last)
                var buf = self.slabs.pop()
                self.reuse_count += UInt64(1)
                return buf^
        var cap = self.slab_size if self.slab_size >= need else need
        self.alloc_count += UInt64(1)
        return BytesMut(capacity=cap)

    def release(mut self, var buf: BytesMut):
        """Returns a slab to the shard-local pool unless oversized or the pool is full.
        """
        buf.clear()
        var reclaimed = buf.reclaim_if_unique()
        if buf.capacity() > self.max_retained_bytes:
            return
        if len(self.slabs) < self.max_slabs:
            self.slabs.append(buf^)
            return
        if reclaimed:
            for i in range(len(self.slabs)):
                self.slabs[i].clear()
                _ = self.slabs[i].reclaim_if_unique()
                if self.slabs[i].spare_capacity() < Self.MIN_SPARE_BYTES:
                    self.slabs[i] = buf^
                    return

    @inline(.always)
    def ensure_spare(
        mut self, var buf: BytesMut, min_spare: Int = Self.MIN_SPARE_BYTES
    ) -> BytesMut:
        """Ensures an empty `buf` has at least `min_spare` bytes of spare capacity via reclaim or pool rotation.
        """
        var need = min_spare if min_spare > 0 else 1
        if buf.spare_capacity() >= need:
            return buf^
        if len(buf) == 0:
            _ = buf.reclaim_if_unique()
            if buf.spare_capacity() >= need:
                return buf^
            var fresh = self.acquire(need)
            self.release(buf^)
            return fresh^
        return buf^


struct _CompStreamPayload(Deinitable, Movable):
    """Payload for an incremental `Body.Stream` compression producer fiber."""

    var sender: BodySender
    var in_stream: BodyStream
    var extra_stop: StopToken
    var chosen: ContentEncoding
    var config: CompressionConfig
    var buf_pool: LocalRc[_CompStreamBufPool]

    def __init__(
        out self,
        var sender: BodySender,
        var in_stream: BodyStream,
        extra_stop: StopToken,
        chosen: ContentEncoding,
        config: CompressionConfig,
        var buf_pool: LocalRc[_CompStreamBufPool],
    ):
        self.sender = sender^
        self.in_stream = in_stream^
        self.extra_stop = extra_stop.copy()
        self.chosen = chosen
        self.config = config
        self.buf_pool = buf_pool^

    def into_parts(
        deinit self,
    ) -> Tuple[
        BodySender,
        BodyStream,
        StopToken,
        ContentEncoding,
        CompressionConfig,
        LocalRc[_CompStreamBufPool],
    ]:
        return (
            self.sender^,
            self.in_stream^,
            self.extra_stop^,
            self.chosen,
            self.config,
            self.buf_pool^,
        )


def _compress_stream_producer(mut wio: WebIo, var payload: _CompStreamPayload):
    var sender, in_stream, extra_stop, chosen, config, buf_pool = (
        payload^.into_parts()
    )

    var peer_stop = sender.peer_stop_token()
    var enc: StreamEncoder
    try:
        enc = StreamEncoder(chosen, config)
    except err:
        in_stream.abort()
        sender.fail(err.to_http_error())
        return

    var pool_ptr = buf_pool.as_mut_ptr()
    var out_buf = pool_ptr[].acquire()
    var aborted = False
    var failed_err: Optional[HttpError] = None

    while True:
        if (
            sender.is_closed()
            or peer_stop.stop_requested()
            or extra_stop.stop_requested()
        ):
            aborted = True
            break

        var chunk_opt: Optional[Bytes]
        try:
            chunk_opt = in_stream.next_chunk(wio, stop_token=peer_stop)
        except err:
            if (
                sender.is_closed()
                or peer_stop.stop_requested()
                or extra_stop.stop_requested()
            ):
                aborted = True
            else:
                failed_err = Optional(err^)
            break

        if not chunk_opt:
            break

        var chunk = chunk_opt.unsafe_take()
        var sp = chunk.as_span()
        if len(sp) == 0:
            continue

        out_buf = pool_ptr[].ensure_spare(out_buf^)
        try:
            enc.write(sp, out_buf)
        except err:
            failed_err = Optional(err.to_http_error())
            break

        if len(out_buf) > 0:
            var out_chunk = out_buf.split_to(len(out_buf)).freeze()
            try:
                sender.send_data(wio, out_chunk^, stop_token=extra_stop)
            except:
                aborted = True
                break

    if aborted:
        pool_ptr[].release(out_buf^)
        in_stream.abort()
        sender.close()
    elif failed_err:
        pool_ptr[].release(out_buf^)
        in_stream.abort()
        sender.fail(failed_err.unsafe_take())
    else:
        var pending_trailers = in_stream.take_trailers()
        out_buf = pool_ptr[].ensure_spare(out_buf^)
        try:
            enc.finish(out_buf)
        except err:
            pool_ptr[].release(out_buf^)
            sender.fail(err.to_http_error())
            return
        var send_ok = True
        if len(out_buf) > 0:
            var tail = out_buf.split_to(len(out_buf)).freeze()
            pool_ptr[].release(out_buf^)
            try:
                sender.send_data(wio, tail^, stop_token=extra_stop)
            except:
                send_ok = False
        else:
            pool_ptr[].release(out_buf^)
        if send_ok and pending_trailers:
            try:
                sender.send_trailers(
                    wio, pending_trailers.unsafe_take(), stop_token=extra_stop
                )
            except:
                pass
        sender.close()


def _compress_stream_eager[
    I: Io
](
    mut io: I,
    var in_stream: BodyStream,
    chosen: ContentEncoding,
    config: CompressionConfig,
    tok: StopToken,
    mut buf_pool: _CompStreamBufPool,
) -> Body:
    var enc: StreamEncoder
    try:
        enc = StreamEncoder(chosen, config)
    except err:
        in_stream.abort()
        var tx, err_body = BodyChannel.create(capacity=1)
        tx.fail(err.to_http_error())
        return err_body^

    var out_buf = buf_pool.acquire()
    var out_chunks = List[Bytes]()
    var failed_err: Optional[HttpError] = None

    while True:
        var chunk_opt: Optional[Bytes]
        try:
            chunk_opt = in_stream.next_chunk(io, stop_token=tok)
        except err:
            failed_err = Optional(err^)
            break
        if not chunk_opt:
            break
        var chunk = chunk_opt.unsafe_take()
        var sp = chunk.as_span()
        if len(sp) == 0:
            continue
        out_buf = buf_pool.ensure_spare(out_buf^)
        try:
            enc.write(sp, out_buf)
        except err:
            failed_err = Optional(err.to_http_error())
            break
        if len(out_buf) > 0:
            out_chunks.append(out_buf.split_to(len(out_buf)).freeze())

    if failed_err:
        buf_pool.release(out_buf^)
        in_stream.abort()
        var tx, err_body = BodyChannel.create(capacity=1)
        tx.fail(failed_err.unsafe_take())
        return err_body^

    var trailers = in_stream.take_trailers()
    out_buf = buf_pool.ensure_spare(out_buf^)
    try:
        enc.finish(out_buf)
    except err:
        buf_pool.release(out_buf^)
        var tx, err_body = BodyChannel.create(capacity=1)
        tx.fail(err.to_http_error())
        return err_body^

    if len(out_buf) > 0:
        out_chunks.append(out_buf.split_to(len(out_buf)).freeze())
    buf_pool.release(out_buf^)
    return Body.stream(BodyStream.from_chunks(out_chunks^, trailers^))


# ===-----------------------------------------------------------------------===#
# CompressionLayer (`zstd`, `br`, `gzip`, `deflate`)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _call_inner_comp[
    S: Service
](
    mut inner: S, mut io: Some[Io], var req: Request, tok: StopToken
) raises HttpError -> Response:
    comptime assert (
        S.Request == Request
    ), "compression inner Service.Request must be perno_http.Request"
    comptime assert (
        S.Response == Response
    ), "compression inner Service.Response must be perno_http.Response"
    comptime assert (
        S.Error == HttpError
    ), "compression inner Service.Error must be perno_http.HttpError"
    try:
        var raw = inner.call(io, rebind_var[S.Request](req^), tok)
        return rebind_var[Response](raw^)
    except err:
        raise rebind_var[HttpError](err^)


struct CompressionService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Service,
):
    """Middleware `Service` compressing eligible responses via `perno_compress` (`zstd`, `br`, `gzip`, `deflate`).
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _config: CompressionConfig
    var _tracker: ShardStreamTracker
    var _buf_pool: LocalRc[_CompStreamBufPool]
    var _metrics: Optional[MetricsRegistry]

    def __init__(
        out self,
        var inner: Self.S,
        config: CompressionConfig,
        var metrics: Optional[MetricsRegistry] = None,
    ):
        self._inner = inner^
        self._config = config
        self._tracker = ShardStreamTracker()
        self._buf_pool = LocalRc(_CompStreamBufPool())
        self._metrics = metrics^

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._config = copy._config
        self._tracker = copy._tracker.copy()
        self._buf_pool = copy._buf_pool.copy()
        self._metrics = copy._metrics.copy()

    def _compress_stream_body[
        I: Io
    ](
        mut self,
        mut io: I,
        mut resp: Response,
        chosen: ContentEncoding,
        tok: StopToken,
        strip_head: Bool = False,
    ):
        if case .some(cl_sp) = resp.headers.get_span(HeaderId.CONTENT_LENGTH):
            if case .some(cl) = parse_decimal_int(cl_sp):
                if cl < self._config.min_compress_bytes:
                    return

        _append_vary_accept_encoding(resp.headers)
        if chosen.is_identity():
            return

        var in_stream_opt = resp.body.take_stream()
        if not in_stream_opt:
            return
        var in_stream = in_stream_opt.unsafe_take()

        var enc_val = chosen.as_static_bytes()
        if strip_head:
            # Deferred HEAD -> GET on a streaming body: emit matching compression
            # headers without spawning a throwaway producer fiber.
            in_stream.abort()
            _ = resp.headers.remove(HeaderId.CONTENT_LENGTH)
            resp.headers.append_validated(
                HeaderId.CONTENT_ENCODING, Bytes(), enc_val^
            )
            _weaken_etag(resp.headers)
            if case .some(ref met) = self._metrics:
                met.record_compressed(io.io_shard_id())
            return

        if not io.supports_concurrency():
            _ = resp.headers.remove(HeaderId.CONTENT_LENGTH)
            resp.headers.append_validated(
                HeaderId.CONTENT_ENCODING, Bytes(), enc_val^
            )
            _weaken_etag(resp.headers)
            var pool_ptr = self._buf_pool.as_mut_ptr()
            resp.body = _compress_stream_eager(
                io, in_stream^, chosen, self._config, tok, pool_ptr[]
            )
            if case .some(ref met) = self._metrics:
                met.record_compressed(io.io_shard_id())
            return

        if tok.stop_requested():
            in_stream.abort()
            return
        var shutdown_tok = self._tracker.stop_token()
        # Never bind request-scoped `tok` (e.g. stack-pinned TimeoutStopGuard)
        # into `BodyChannel` since `out_body` outlives `Service.call()`.
        var tx, out_body = BodyChannel.open(io, capacity=8)

        try:
            spawn_tracked_task[_CompStreamPayload, _compress_stream_producer](
                io,
                _CompStreamPayload(
                    tx^,
                    in_stream^,
                    shutdown_tok,
                    chosen,
                    self._config,
                    self._buf_pool.copy(),
                ),
                Optional(self._tracker.copy()),
            )
        except:
            out_body^.abort()
            return

        _ = resp.headers.remove(HeaderId.CONTENT_LENGTH)
        resp.headers.append_validated(
            HeaderId.CONTENT_ENCODING, Bytes(), enc_val^
        )
        _weaken_etag(resp.headers)
        resp.body = out_body^
        if case .some(ref met) = self._metrics:
            met.record_compressed(io.io_shard_id())

    def _maybe_compress[
        I: Io
    ](
        mut self,
        mut io: I,
        mut resp: Response,
        chosen: ContentEncoding,
        req_opt_out: Bool,
        tok: StopToken,
        strip_head: Bool = False,
    ):
        if (
            not self._config.enable_zstd
            and not self._config.enable_brotli
            and not self._config.enable_gzip
            and not self._config.enable_deflate
        ):
            return
        if req_opt_out or resp.extensions.contains[NoCompression]():
            return
        if has_no_transform(resp.headers):
            return
        if resp.status.must_omit_body():
            return
        if resp.headers.contains(HeaderId.CONTENT_ENCODING):
            return
        if not is_compressible_content_type(resp.headers):
            return
        if resp.body.is_stream():
            self._compress_stream_body(
                io, resp, chosen, tok, strip_head=strip_head
            )
            return
        if resp.body.is_empty():
            if case .some(cl_sp) = resp.headers.get_span(
                HeaderId.CONTENT_LENGTH
            ):
                if case .some(cl) = parse_decimal_int(cl_sp):
                    if cl >= self._config.min_compress_bytes:
                        _append_vary_accept_encoding(resp.headers)
            return
        var raw_opt = resp.body.as_bytes()
        if not raw_opt:
            return
        var raw = raw_opt.unsafe_take()
        if len(raw) < self._config.min_compress_bytes:
            return

        # RFC 9110 §12.5.5: ALWAYS emit Vary: Accept-Encoding on compressible
        # responses even when serving uncompressed (chosen == IDENTITY).
        _append_vary_accept_encoding(resp.headers)
        if chosen.is_identity():
            return

        var compressed: Bytes
        try:
            compressed = compress(chosen, raw.as_span(), self._config)
        except:
            return

        resp.headers.append_validated(
            HeaderId.CONTENT_ENCODING,
            Bytes(),
            chosen.as_static_bytes(),
        )
        _ = resp.headers.remove(HeaderId.CONTENT_LENGTH)
        resp.headers.append_validated(
            HeaderId.CONTENT_LENGTH,
            Bytes(),
            _write_uint_bytes(len(compressed)),
        )
        _weaken_etag(resp.headers)
        resp.body = Body.full(compressed^)
        if case .some(ref met) = self._metrics:
            met.record_compressed(io.io_shard_id())

    @inline(.always)
    def _finish_response[
        I: Io
    ](
        mut self,
        mut io: I,
        mut resp: Response,
        chosen: ContentEncoding,
        req_opt_out: Bool,
        tok: StopToken,
        owns_head_defer: Bool,
    ):
        var strip_head = False
        if owns_head_defer and not resp.extensions.is_empty():
            strip_head = Bool(resp.extensions.remove[_PendingHeadBodyStrip]())
        var was_stream = resp.body.is_stream()
        self._maybe_compress(
            io, resp, chosen, req_opt_out, tok, strip_head=strip_head
        )
        if strip_head:
            if (
                not was_stream
                and not resp.status.must_omit_body()
                and not resp.headers.contains(HeaderId.CONTENT_LENGTH)
            ):
                if case .some(klen) = resp.body.known_len():
                    resp.headers.append_validated(
                        HeaderId.CONTENT_LENGTH,
                        Bytes(),
                        _write_uint_bytes(klen),
                    )
            resp.take_body().abort()

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        var req_opt_out = req.extensions.contains[NoCompression]()
        var chosen = negotiate_content_encoding(req.headers, self._config)
        var owns_head_defer = False
        if req.method == Method.HEAD and (
            req.extensions.is_empty()
            or not req.extensions.contains[_DeferHeadBodyStrip]()
        ):
            _ = req.extensions.insert(_DeferHeadBodyStrip())
            owns_head_defer = True
        var resp = _call_inner_comp(self._inner, io, req^, tok)
        self._finish_response(
            io, resp, chosen, req_opt_out, tok, owns_head_defer
        )
        return resp^

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        var req_opt_out = req.extensions.contains[NoCompression]()
        var chosen = negotiate_content_encoding(req.headers, self._config)
        var owns_head_defer = False
        if req.method == Method.HEAD and (
            req.extensions.is_empty()
            or not req.extensions.contains[_DeferHeadBodyStrip]()
        ):
            _ = req.extensions.insert(_DeferHeadBodyStrip())
            owns_head_defer = True
        var resp: Response
        comptime if conforms_to(Self.S, BodyLimitAware):
            resp = (
                Pointer(to=self._inner)
                .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                .call_with_body_limit(io, req^, tok, body_limit)
            )
        else:
            resp = _call_inner_comp(self._inner, io, req^, tok)
        self._finish_response(
            io, resp, chosen, req_opt_out, tok, owns_head_defer
        )
        return resp^

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        self._tracker.request_shutdown(io.worker())
        self._inner.on_shard_shutdown(io)
        self._tracker.wait_all(io)


struct CompressionLayer(Copyable, Deinitable, Layer, Movable, Send, Sync):
    """Response compression `Layer` over `perno_compress` (`zstd` level 3, `br` quality 4, `gzip`, `deflate`).
    """

    comptime Wrapped[S: Service] = CompressionService[S]

    var config: CompressionConfig
    var metrics: Optional[MetricsRegistry]

    def __init__(
        out self,
        config: CompressionConfig,
        var metrics: Optional[MetricsRegistry] = None,
    ):
        self.config = config
        self.metrics = metrics^

    def __init__(
        out self,
        *,
        enable_zstd: Bool = True,
        enable_brotli: Bool = True,
        enable_gzip: Bool = True,
        enable_deflate: Bool = True,
        zstd_level: Int = ZSTD_DEFAULT_LEVEL,
        brotli_quality: Int = BROTLI_DEFAULT_QUALITY,
        brotli_lgwin: Int = BROTLI_DEFAULT_LGWIN,
        deflate_level: Int = DEFLATE_DEFAULT_LEVEL,
        min_compress_bytes: Int = 256,
        var metrics: Optional[MetricsRegistry] = None,
    ):
        self.config = CompressionConfig(
            enable_zstd=enable_zstd,
            enable_brotli=enable_brotli,
            enable_gzip=enable_gzip,
            enable_deflate=enable_deflate,
            zstd_level=zstd_level,
            brotli_quality=brotli_quality,
            brotli_lgwin=brotli_lgwin,
            deflate_level=deflate_level,
            min_compress_bytes=min_compress_bytes,
        )
        self.metrics = metrics^

    def __init__(out self, *, copy: Self):
        self.config = copy.config
        self.metrics = copy.metrics.copy()

    def layer[S: Service](deinit self, var inner: S) -> CompressionService[S]:
        return CompressionService[S](inner^, self.config, self.metrics^)


# ===-----------------------------------------------------------------------===#
# DecompressionLayer (Bounded Anti-Bomb Request Decompression)
# ===-----------------------------------------------------------------------===#


struct DecompressionService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Send where conforms_to(S, Send),
    Service,
):
    """Middleware `Service` decompressing `zstd`/`br`/`gzip`/`deflate` requests with anti-bomb limits.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _limits: DecompressionLimits
    var _metrics: Optional[MetricsRegistry]

    def __init__(
        out self,
        var inner: Self.S,
        limits: DecompressionLimits,
        var metrics: Optional[MetricsRegistry] = None,
    ):
        self._inner = inner^
        self._limits = limits
        self._metrics = metrics^

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._limits = copy._limits
        self._metrics = copy._metrics.copy()

    def _decompress_request[
        I: Io
    ](self, mut io: I, mut req: Request, body_limit: Int = -1) raises Rejection:
        var layers: List[ContentEncoding]
        try:
            layers = parse_content_encodings(
                req.headers, self._limits.max_encoding_layers
            )
        except err:
            raise _compress_error_to_rejection(err)

        if len(layers) == 0:
            return

        # Enforce outer BodyLimitLayer cap BEFORE decompression to prevent
        # RAM amplification past the route/request body limit.
        var eff_limits = self._limits
        if body_limit >= 0:
            if body_limit < eff_limits.max_compressed_bytes:
                eff_limits.max_compressed_bytes = body_limit
            if body_limit < eff_limits.max_decompressed_bytes:
                eff_limits.max_decompressed_bytes = body_limit

        if case .some(cl_sp) = req.headers.get_span(HeaderId.CONTENT_LENGTH):
            if case .some(cl) = parse_decimal_int(cl_sp):
                if cl > eff_limits.max_compressed_bytes:
                    req.take_body().abort()
                    raise _reject_bomb()
            else:
                req.take_body().abort()
                raise Rejection.bad_request("invalid content-length")

        if case .some(klen) = req.body.known_len():
            if klen > eff_limits.max_compressed_bytes:
                req.take_body().abort()
                raise _reject_bomb()

        var raw_body = req.take_body()
        var compressed: Bytes
        try:
            compressed = raw_body^.collect(
                io, max_bytes=eff_limits.max_compressed_bytes
            )
        except err:
            var rej = Rejection.from_http_error(err)
            if rej.status == StatusCode.PAYLOAD_TOO_LARGE:
                raise _reject_bomb()
            raise rej^

        var comp_limits = eff_limits.to_compress_limits()
        var wire_len = len(compressed)
        var cur = compressed^
        var idx = len(layers) - 1
        while idx >= 0:
            var enc = layers[idx]
            try:
                cur = decompress(
                    enc, cur.as_span(), comp_limits, compressed_basis=wire_len
                )
            except err:
                raise _compress_error_to_rejection(err)
            idx -= 1

        _ = req.headers.remove(HeaderId.CONTENT_ENCODING)
        _ = req.headers.remove(HeaderId.CONTENT_LENGTH)
        req.headers.append_validated(
            HeaderId.CONTENT_LENGTH,
            Bytes(),
            _write_uint_bytes(len(cur)),
        )
        req.body = Body.full(cur^)

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        try:
            self._decompress_request(io, req, -1)
        except rej:
            if rej.code == WebErrorCode.DECOMPRESSION_LIMIT:
                if case .some(ref met) = self._metrics:
                    met.record_bomb_blocked(io.io_shard_id())
            req.take_body().abort()
            return rej^.into_response()
        return _call_inner_comp(self._inner, io, req^, tok)

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        try:
            self._decompress_request(io, req, body_limit)
        except rej:
            if rej.code == WebErrorCode.DECOMPRESSION_LIMIT:
                if case .some(ref met) = self._metrics:
                    met.record_bomb_blocked(io.io_shard_id())
            req.take_body().abort()
            return rej^.into_response()
        comptime if conforms_to(Self.S, BodyLimitAware):
            return (
                Pointer(to=self._inner)
                .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                .call_with_body_limit(io, req^, tok, body_limit)
            )
        else:
            return _call_inner_comp(self._inner, io, req^, tok)

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        self._inner.on_shard_shutdown(io)


struct DecompressionLayer(Copyable, Deinitable, Layer, Movable, Send, Sync):
    """Request decompression `Layer` (`zstd`, `br`, `gzip`, `deflate`) with anti-bomb limits (`413`/`415`/`400`).
    """

    comptime Wrapped[S: Service] = DecompressionService[S]

    var limits: DecompressionLimits
    var metrics: Optional[MetricsRegistry]

    def __init__(
        out self,
        limits: DecompressionLimits,
        var metrics: Optional[MetricsRegistry] = None,
    ):
        self.limits = limits
        self.metrics = metrics^

    def __init__(
        out self,
        limits: CompressDecompressionLimits,
        var metrics: Optional[MetricsRegistry] = None,
    ):
        self.limits = DecompressionLimits.from_compress_limits(limits)
        self.metrics = metrics^

    def __init__(
        out self,
        *,
        max_compressed_bytes: Int = 16 * 1024 * 1024,
        max_decompressed_bytes: Int = 16 * 1024 * 1024,
        max_expansion_ratio: Int = 100,
        min_ratio_exempt_bytes: Int = 4096,
        max_encoding_layers: Int = 2,
        var metrics: Optional[MetricsRegistry] = None,
    ):
        self.limits = DecompressionLimits(
            max_compressed_bytes=max_compressed_bytes,
            max_decompressed_bytes=max_decompressed_bytes,
            max_expansion_ratio=max_expansion_ratio,
            min_ratio_exempt_bytes=min_ratio_exempt_bytes,
            max_encoding_layers=max_encoding_layers,
        )
        self.metrics = metrics^

    def __init__(out self, *, copy: Self):
        self.limits = copy.limits
        self.metrics = copy.metrics.copy()

    def layer[S: Service](deinit self, var inner: S) -> DecompressionService[S]:
        return DecompressionService[S](inner^, self.limits, self.metrics^)
