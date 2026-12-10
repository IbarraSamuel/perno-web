"""Pure-Mojo RFC 1951 DEFLATE, RFC 1952 gzip, RFC 1950 zlib, CRC-32/Adler-32, `CompressionLayer`, and `DecompressionLayer`."""

from std.atomic import Atomic, Ordering
from std.builtin.globals import global_constant
from std.builtin.rebind import downcast, rebind_var
from std.collections import Array, List, Span
from std.memory import (
    Allocation,
    ArcPointer,
    Layout,
    MaybeUninit,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
    forget_deinit,
)

from perno import StopSource, StopToken
from perno.bytes import Bytes, BytesMut
from perno.service import Layer, Service
from perno.spi import Io, LocalNotify, Send, Sync, WaitNode, WorkerHandle
from perno_http import (
    Body,
    BodyChannel,
    BodyStream,
    HeaderId,
    HeaderMap,
    HttpError,
    Request,
    Response,
    StatusCode,
)
from perno_http.spi import (
    BodySender,
    ascii_eq_ignore_case,
    ascii_starts_with_ignore_case,
    parse_accept_encoding,
    parse_content_encoding_tokens,
    trim_ows,
    weaken_etag,
)
from perno_web.error import Rejection, WebErrorCode
from perno_web.extract import WebIo, parse_decimal_int
from perno_web.response import BodyLimitAware


# ===-----------------------------------------------------------------------===#
# Checksums: Slicing-by-8 IEEE CRC-32 & Adler-32
# ===-----------------------------------------------------------------------===#


def _build_crc32_tables() -> Array[UInt32, 2048]:
    var tables = Array[UInt32, 2048](fill=UInt32(0))
    for i in range(256):
        var c = UInt32(i)
        for _ in range(8):
            if (c & UInt32(1)) != 0:
                c = UInt32(0xEDB88320) ^ (c >> UInt32(1))
            else:
                c = c >> UInt32(1)
        tables[i] = c
    for t in range(1, 8):
        var prev_base = (t - 1) * 256
        var cur_base = t * 256
        for i in range(256):
            var c = tables[prev_base + i]
            tables[cur_base + i] = tables[Int(c & UInt32(0xFF))] ^ (
                c >> UInt32(8)
            )
    return tables^


comptime _CRC32_TABLES: Array[UInt32, 2048] = _build_crc32_tables()


@inline(.always)
def crc32_update(seed: UInt32, data: Span[UInt8, _]) -> UInt32:
    """Updates an IEEE CRC-32 state using slicing-by-8."""
    ref tbl = global_constant[_CRC32_TABLES]()
    var crc = ~seed
    var n = len(data)
    var i = 0
    while i + 8 <= n:
        var lo = (
            UInt32(data[i])
            | (UInt32(data[i + 1]) << UInt32(8))
            | (UInt32(data[i + 2]) << UInt32(16))
            | (UInt32(data[i + 3]) << UInt32(24))
        ) ^ crc
        var hi = (
            UInt32(data[i + 4])
            | (UInt32(data[i + 5]) << UInt32(8))
            | (UInt32(data[i + 6]) << UInt32(16))
            | (UInt32(data[i + 7]) << UInt32(24))
        )
        crc = (
            tbl[7 * 256 + Int(lo & UInt32(0xFF))]
            ^ tbl[6 * 256 + Int((lo >> UInt32(8)) & UInt32(0xFF))]
            ^ tbl[5 * 256 + Int((lo >> UInt32(16)) & UInt32(0xFF))]
            ^ tbl[4 * 256 + Int((lo >> UInt32(24)) & UInt32(0xFF))]
            ^ tbl[3 * 256 + Int(hi & UInt32(0xFF))]
            ^ tbl[2 * 256 + Int((hi >> UInt32(8)) & UInt32(0xFF))]
            ^ tbl[1 * 256 + Int((hi >> UInt32(16)) & UInt32(0xFF))]
            ^ tbl[Int((hi >> UInt32(24)) & UInt32(0xFF))]
        )
        i += 8
    while i < n:
        crc = tbl[Int((crc ^ UInt32(data[i])) & UInt32(0xFF))] ^ (
            crc >> UInt32(8)
        )
        i += 1
    return ~crc


@inline(.always)
def crc32(data: Span[UInt8, _]) -> UInt32:
    """Computes IEEE CRC-32 over `data`."""
    return crc32_update(UInt32(0), data)


struct Crc32(Copyable, Defaultable, Movable, Send, TrivialRegisterPassable):
    """Incremental IEEE CRC-32 accumulator."""

    var _state: UInt32

    @inline(.always)
    def __init__(out self):
        self._state = UInt32(0)

    @inline(.always)
    def update(mut self, data: Span[UInt8, _]):
        self._state = crc32_update(self._state, data)

    @inline(.always)
    def finalize(self) -> UInt32:
        return self._state

    @inline(.always)
    def reset(mut self):
        self._state = UInt32(0)


@inline(.always)
def adler32_update(seed: UInt32, data: Span[UInt8, _]) -> UInt32:
    """Updates an RFC 1950 Adler-32 checksum with deferred modulo batching."""
    comptime BASE: UInt32 = 65521
    comptime NMAX: Int = 5552
    var s1 = seed & UInt32(0xFFFF)
    var s2 = (seed >> UInt32(16)) & UInt32(0xFFFF)
    var n = len(data)
    var i = 0
    while i < n:
        var end = i + NMAX
        if end > n:
            end = n
        while i < end:
            s1 += UInt32(data[i])
            s2 += s1
            i += 1
        s1 %= BASE
        s2 %= BASE
    return (s2 << UInt32(16)) | s1


@inline(.always)
def adler32(data: Span[UInt8, _]) -> UInt32:
    """Computes RFC 1950 Adler-32 over `data`."""
    return adler32_update(UInt32(1), data)


struct Adler32(Copyable, Defaultable, Movable, Send, TrivialRegisterPassable):
    """Incremental RFC 1950 Adler-32 accumulator."""

    var _state: UInt32

    @inline(.always)
    def __init__(out self):
        self._state = UInt32(1)

    @inline(.always)
    def update(mut self, data: Span[UInt8, _]):
        self._state = adler32_update(self._state, data)

    @inline(.always)
    def finalize(self) -> UInt32:
        return self._state

    @inline(.always)
    def reset(mut self):
        self._state = UInt32(1)


# ===-----------------------------------------------------------------------===#
# Decompression Bomb Limits
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct DecompressionLimits(
    Copyable, Defaultable, Equatable, Movable, Send, TrivialRegisterPassable
):
    """Strict incremental decompression-bomb protection limits."""

    var max_compressed_bytes: Int
    var max_decompressed_bytes: Int
    var max_expansion_ratio: Int
    var min_ratio_exempt_bytes: Int
    var max_encoding_layers: Int

    @inline(.always)
    def __init__(out self):
        self.max_compressed_bytes = 16 * 1024 * 1024
        self.max_decompressed_bytes = 16 * 1024 * 1024
        self.max_expansion_ratio = 100
        self.min_ratio_exempt_bytes = 4096
        self.max_encoding_layers = 2


@inline(.always)
def _reject_bomb() -> Rejection:
    return Rejection(
        status=StatusCode.PAYLOAD_TOO_LARGE,
        code=WebErrorCode.DECOMPRESSION_LIMIT,
        message="decompressed payload exceeds limit",
    )


@inline(.always)
def _reject_corrupt(
    msg: StaticString = "corrupt compressed stream",
) -> Rejection:
    return Rejection(
        status=StatusCode.BAD_REQUEST,
        code=WebErrorCode.CORRUPT_COMPRESSED_BODY,
        message=msg,
    )


@inline(.always)
def _check_bomb_limits(
    produced: Int, compressed_basis: Int, limits: DecompressionLimits
) raises Rejection:
    if produced > limits.max_decompressed_bytes:
        raise _reject_bomb()
    if (
        produced > limits.min_ratio_exempt_bytes
        and limits.max_expansion_ratio > 0
    ):
        var denom = compressed_basis if compressed_basis > 0 else 1
        if produced > denom * limits.max_expansion_ratio:
            raise _reject_bomb()


# ===-----------------------------------------------------------------------===#
# RFC 1951 Constants & Bit-Level I/O
# ===-----------------------------------------------------------------------===#


comptime _CL_ORDER = [
    16,
    17,
    18,
    0,
    8,
    7,
    9,
    6,
    10,
    5,
    11,
    4,
    12,
    3,
    13,
    2,
    14,
    1,
    15,
]

comptime _LEN_BASE = [
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    13,
    15,
    17,
    19,
    23,
    27,
    31,
    35,
    43,
    51,
    59,
    67,
    83,
    99,
    115,
    131,
    163,
    195,
    227,
    258,
]
comptime _LEN_EXTRA = [
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    1,
    1,
    1,
    1,
    2,
    2,
    2,
    2,
    3,
    3,
    3,
    3,
    4,
    4,
    4,
    4,
    5,
    5,
    5,
    5,
    0,
]

comptime _DIST_BASE = [
    1,
    2,
    3,
    4,
    5,
    7,
    9,
    13,
    17,
    25,
    33,
    49,
    65,
    97,
    129,
    193,
    257,
    385,
    513,
    769,
    1025,
    1537,
    2049,
    3073,
    4097,
    6145,
    8193,
    12289,
    16385,
    24577,
]
comptime _DIST_EXTRA = [
    0,
    0,
    0,
    0,
    1,
    1,
    2,
    2,
    3,
    3,
    4,
    4,
    5,
    5,
    6,
    6,
    7,
    7,
    8,
    8,
    9,
    9,
    10,
    10,
    11,
    11,
    12,
    12,
    13,
    13,
]


@inline(.always)
def _bit_reverse(code: UInt32, bits: Int) -> UInt32:
    var res: UInt32 = 0
    var c = code
    for _ in range(bits):
        res = (res << UInt32(1)) | (c & UInt32(1))
        c >>= UInt32(1)
    return res


struct _BitReader[origin: Origin]:
    var data: Span[UInt8, Self.origin]
    var pos: Int
    var bitbuf: UInt64
    var bitcnt: Int

    @inline(.always)
    def __init__(out self, data: Span[UInt8, Self.origin]):
        self.data = data
        self.pos = 0
        self.bitbuf = 0
        self.bitcnt = 0

    @inline(.always)
    def _refill(mut self):
        while self.bitcnt <= 56 and self.pos < len(self.data):
            self.bitbuf |= UInt64(self.data[self.pos]) << UInt64(self.bitcnt)
            self.pos += 1
            self.bitcnt += 8

    @inline(.always)
    def ensure(mut self, n: Int) raises Rejection:
        self._refill()
        if self.bitcnt < n:
            raise _reject_corrupt("unexpected EOF in deflate stream")

    @inline(.always)
    def read_bits(mut self, n: Int) raises Rejection -> Int:
        if n == 0:
            return 0
        self.ensure(n)
        var mask = (UInt64(1) << UInt64(n)) - UInt64(1)
        var v = Int(self.bitbuf & mask)
        self.bitbuf >>= UInt64(n)
        self.bitcnt -= n
        return v

    @inline(.always)
    def read_bit(mut self) raises Rejection -> UInt32:
        self.ensure(1)
        var b = UInt32(self.bitbuf & UInt64(1))
        self.bitbuf >>= UInt64(1)
        self.bitcnt -= 1
        return b

    @inline(.always)
    def align_byte(mut self):
        var discard = self.bitcnt & 7
        self.bitbuf >>= UInt64(discard)
        self.bitcnt -= discard

    @inline(.always)
    def byte_pos(self) -> Int:
        return self.pos - (self.bitcnt // 8)

    def read_aligned_u16_le(mut self) raises Rejection -> Int:
        self.align_byte()
        var bp = self.byte_pos()
        if bp + 2 > len(self.data):
            raise _reject_corrupt("unexpected EOF in stored block header")
        var v = Int(self.data[bp]) | (Int(self.data[bp + 1]) << 8)
        self.pos = bp + 2
        self.bitbuf = 0
        self.bitcnt = 0
        return v

    def read_aligned_bytes(
        mut self, count: Int, mut out: BytesMut
    ) raises Rejection:
        self.align_byte()
        var bp = self.byte_pos()
        if bp + count > len(self.data):
            raise _reject_corrupt("unexpected EOF in stored block data")
        out.extend(self.data.unsafe_subspan(offset=bp, length=count))
        self.pos = bp + count
        self.bitbuf = 0
        self.bitcnt = 0


struct _BitWriter:
    var out: BytesMut
    var bitbuf: UInt64
    var bitcnt: Int

    @inline(.always)
    def __init__(out self, capacity: Int = 256):
        self.out = BytesMut(capacity=capacity)
        self.bitbuf = 0
        self.bitcnt = 0

    @inline(.always)
    def _flush_bytes(mut self):
        while self.bitcnt >= 8:
            self.out.push(UInt8(self.bitbuf & UInt64(0xFF)))
            self.bitbuf >>= UInt64(8)
            self.bitcnt -= 8

    @inline(.always)
    def write_bits(mut self, val: UInt32, n: Int):
        if n <= 0:
            return
        self.bitbuf |= UInt64(val) << UInt64(self.bitcnt)
        self.bitcnt += n
        self._flush_bytes()

    @inline(.always)
    def align_byte(mut self):
        if self.bitcnt > 0:
            self.out.push(UInt8(self.bitbuf & UInt64(0xFF)))
            self.bitbuf = 0
            self.bitcnt = 0

    @inline(.always)
    def write_u16_le(mut self, v: UInt16):
        self.out.push(UInt8(v & UInt16(0xFF)))
        self.out.push(UInt8((v >> UInt16(8)) & UInt16(0xFF)))

    @inline(.always)
    def write_u32_le(mut self, v: UInt32):
        self.out.push(UInt8(v & UInt32(0xFF)))
        self.out.push(UInt8((v >> UInt32(8)) & UInt32(0xFF)))
        self.out.push(UInt8((v >> UInt32(16)) & UInt32(0xFF)))
        self.out.push(UInt8((v >> UInt32(24)) & UInt32(0xFF)))

    @inline(.always)
    def write_u32_be(mut self, v: UInt32):
        self.out.push(UInt8((v >> UInt32(24)) & UInt32(0xFF)))
        self.out.push(UInt8((v >> UInt32(16)) & UInt32(0xFF)))
        self.out.push(UInt8((v >> UInt32(8)) & UInt32(0xFF)))
        self.out.push(UInt8(v & UInt32(0xFF)))

    @inline(.always)
    def take_complete_bytes(mut self) -> Bytes:
        """Flushes all complete bytes written so far while preserving partial bits (`0..7`).
        """
        if len(self.out) == 0:
            return Bytes()
        var chunk = self.out.split().freeze()
        _ = self.out.reclaim_if_unique()
        return chunk^

    @inline(.always)
    def finish(deinit self) -> Bytes:
        var out = self.out^
        return out^.freeze()


# ===-----------------------------------------------------------------------===#
# Canonical Huffman Decoder Table (9-bit LUT + 15-bit Canonical Fallback)
# ===-----------------------------------------------------------------------===#


comptime _HUFF_MAX_BITS: Int = 15
comptime _HUFF_LUT_BITS: Int = 9
comptime _HUFF_LUT_SIZE: Int = 1 << _HUFF_LUT_BITS
comptime _HUFF_MAX_SYMS: Int = 288


struct _HuffDecodeTable(Copyable, Defaultable, Deinitable, Movable):
    var lut: Array[UInt32, _HUFF_LUT_SIZE]
    var counts: Array[Int32, 16]
    var first_code: Array[Int32, 16]
    var first_sym: Array[Int32, 16]
    var syms: Array[UInt16, _HUFF_MAX_SYMS]
    var num_active: Int

    def __init__(out self):
        self.lut = Array[UInt32, _HUFF_LUT_SIZE](fill=UInt32(0))
        self.counts = Array[Int32, 16](fill=Int32(0))
        self.first_code = Array[Int32, 16](fill=Int32(0))
        self.first_sym = Array[Int32, 16](fill=Int32(0))
        self.syms = Array[UInt16, _HUFF_MAX_SYMS](fill=UInt16(0))
        self.num_active = 0

    def build(
        mut self, lengths: Span[UInt8, _], num_syms: Int
    ) raises Rejection:
        for i in range(16):
            self.counts[i] = 0
            self.first_code[i] = 0
            self.first_sym[i] = 0
        for i in range(_HUFF_LUT_SIZE):
            self.lut[i] = 0

        var active = 0
        for s in range(num_syms):
            var l = Int(lengths[s])
            if l > _HUFF_MAX_BITS:
                raise _reject_corrupt("huffman code length > 15")
            if l > 0:
                self.counts[l] += 1
                active += 1
        self.num_active = active

        if active == 0:
            return

        # Validate Kraft inequality (allow incomplete single-symbol trees in RFC 1951).
        var left: Int32 = 1
        for bits in range(1, _HUFF_MAX_BITS + 1):
            left <<= 1
            left -= self.counts[bits]
            if left < 0:
                raise _reject_corrupt("oversubscribed huffman tree")
        if left > 0 and active > 1:
            # RFC 1951 forbids incomplete multi-symbol trees for literal/length
            # (single-symbol tree e.g. 1 distance code with length 1 is valid).
            # Note: allow single-symbol or incomplete code-length trees only if
            # strictly 1 symbol, otherwise reject oversubscribed/incomplete.
            if num_syms != 19 and num_syms != 32 and num_syms != 30:
                raise _reject_corrupt("incomplete huffman tree")

        var code: Int32 = 0
        var sym_idx: Int32 = 0
        var next_code = Array[Int32, 16](fill=Int32(0))
        var offsets = Array[Int32, 16](fill=Int32(0))
        for bits in range(1, _HUFF_MAX_BITS + 1):
            self.first_code[bits] = code
            self.first_sym[bits] = sym_idx
            next_code[bits] = code
            offsets[bits] = sym_idx
            code = (code + self.counts[bits]) << 1
            sym_idx += self.counts[bits]

        for s in range(num_syms):
            var l = Int(lengths[s])
            if l > 0:
                var pos = Int(offsets[l])
                self.syms[pos] = UInt16(s)
                offsets[l] = Int32(pos + 1)

                var c = UInt32(next_code[l])
                next_code[l] += 1
                if l <= _HUFF_LUT_BITS:
                    var rev = Int(_bit_reverse(c, l))
                    var entry = (UInt32(l) << UInt32(16)) | UInt32(s)
                    var step = 1 << l
                    var idx = rev
                    while idx < _HUFF_LUT_SIZE:
                        self.lut[idx] = entry
                        idx += step

    @inline(.always)
    def decode(self, mut br: _BitReader[_]) raises Rejection -> Int:
        if self.num_active == 0:
            raise _reject_corrupt("empty huffman table")
        br._refill()
        if br.bitcnt >= _HUFF_LUT_BITS:
            var entry = self.lut[Int(br.bitbuf & UInt64(_HUFF_LUT_SIZE - 1))]
            var l = Int(entry >> UInt32(16))
            if l > 0:
                br.bitbuf >>= UInt64(l)
                br.bitcnt -= l
                return Int(entry & UInt32(0xFFFF))

        var code: Int32 = 0
        for bits in range(1, _HUFF_MAX_BITS + 1):
            code = (code << 1) | Int32(br.read_bit())
            var cnt = self.counts[bits]
            var fc = self.first_code[bits]
            if code >= fc and (code - fc) < cnt:
                var idx = Int(self.first_sym[bits] + (code - fc))
                return Int(self.syms[idx])
        raise _reject_corrupt("invalid huffman code")


def _build_fixed_lit_table() -> _HuffDecodeTable:
    var lit_lens = Array[UInt8, 288](fill=UInt8(0))
    for i in range(0, 144):
        lit_lens[i] = 8
    for i in range(144, 256):
        lit_lens[i] = 9
    for i in range(256, 280):
        lit_lens[i] = 7
    for i in range(280, 288):
        lit_lens[i] = 8
    var lt = _HuffDecodeTable()
    try:
        lt.build(Span(lit_lens), 288)
    except:
        pass
    return lt^


def _build_fixed_dist_table() -> _HuffDecodeTable:
    var dist_lens = Array[UInt8, 32](fill=UInt8(5))
    var dt = _HuffDecodeTable()
    try:
        dt.build(Span(dist_lens), 32)
    except:
        pass
    return dt^


comptime _FIXED_LIT_TABLE: _HuffDecodeTable = _build_fixed_lit_table()
comptime _FIXED_DIST_TABLE: _HuffDecodeTable = _build_fixed_dist_table()


def _build_fixed_enc_lens() -> Array[UInt8, 288]:
    var fix_lens = Array[UInt8, 288](fill=UInt8(0))
    for i in range(0, 144):
        fix_lens[i] = 8
    for i in range(144, 256):
        fix_lens[i] = 9
    for i in range(256, 280):
        fix_lens[i] = 7
    for i in range(280, 288):
        fix_lens[i] = 8
    return fix_lens^


def _build_fixed_enc_codes() -> Array[UInt32, 288]:
    var fix_lens = _build_fixed_enc_lens()
    var fix_codes = Array[UInt32, 288](fill=UInt32(0))
    _assign_canonical_codes(Span(fix_lens), 288, fix_codes)
    return fix_codes^


comptime _FIXED_ENC_LENS: Array[UInt8, 288] = _build_fixed_enc_lens()
comptime _FIXED_ENC_CODES: Array[UInt32, 288] = _build_fixed_enc_codes()


# ===-----------------------------------------------------------------------===#
# RFC 1951 DEFLATE Decoder (`DeflateDecoder`)
# ===-----------------------------------------------------------------------===#


struct DeflateDecoder:
    """Pure-Mojo RFC 1951 DEFLATE decoder with incremental decompression-bomb protection.
    """

    @staticmethod
    def decode_with_consumed(
        compressed: Span[UInt8, _],
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises Rejection -> Tuple[Bytes, Int]:
        var in_len = len(compressed)
        if in_len > limits.max_compressed_bytes:
            raise _reject_bomb()
        var basis = compressed_basis if compressed_basis >= 0 else in_len

        var br = _BitReader(compressed)
        var init_cap = in_len * 2 if in_len * 2 <= 65536 else 65536
        if init_cap < 64:
            init_cap = 64
        var out = BytesMut(capacity=init_cap)

        ref fixed_lt = global_constant[_FIXED_LIT_TABLE]()
        ref fixed_dt = global_constant[_FIXED_DIST_TABLE]()
        var dyn_lt = _HuffDecodeTable()
        var dyn_dt = _HuffDecodeTable()
        var cl_tbl = _HuffDecodeTable()

        var bfinal = 0
        while bfinal == 0:
            bfinal = br.read_bits(1)
            var btype = br.read_bits(2)
            if btype == 3:
                raise _reject_corrupt("reserved deflate block type 3")

            if btype == 0:
                var block_len = br.read_aligned_u16_le()
                var nlen = br.read_aligned_u16_le()
                if (block_len ^ 0xFFFF) != nlen:
                    raise _reject_corrupt("stored block length mismatch")
                _check_bomb_limits(len(out) + block_len, basis, limits)
                br.read_aligned_bytes(block_len, out)
                continue

            var use_dyn = btype == 2
            if use_dyn:
                var hlit = br.read_bits(5) + 257
                var hdist = br.read_bits(5) + 1
                var hclen = br.read_bits(4) + 4
                if hlit > 286 or hdist > 32:
                    raise _reject_corrupt("invalid dynamic huffman header")

                var cl_lens = Array[UInt8, 19](fill=UInt8(0))
                var cl_ord = materialize[_CL_ORDER]()
                for i in range(hclen):
                    cl_lens[cl_ord[i]] = UInt8(br.read_bits(3))
                cl_tbl.build(Span(cl_lens), 19)

                var total_codes = hlit + hdist
                var all_lens = Array[UInt8, 320](fill=UInt8(0))
                var idx = 0
                while idx < total_codes:
                    var sym = cl_tbl.decode(br)
                    if sym < 16:
                        all_lens[idx] = UInt8(sym)
                        idx += 1
                    elif sym == 16:
                        if idx == 0:
                            raise _reject_corrupt(
                                "code 16 at start of code lengths"
                            )
                        var rep = 3 + br.read_bits(2)
                        if idx + rep > total_codes:
                            raise _reject_corrupt("code length repeat overflow")
                        var prev = all_lens[idx - 1]
                        for _ in range(rep):
                            all_lens[idx] = prev
                            idx += 1
                    elif sym == 17:
                        var rep = 3 + br.read_bits(3)
                        if idx + rep > total_codes:
                            raise _reject_corrupt("code length repeat overflow")
                        for _ in range(rep):
                            all_lens[idx] = 0
                            idx += 1
                    else:
                        var rep = 11 + br.read_bits(7)
                        if idx + rep > total_codes:
                            raise _reject_corrupt("code length repeat overflow")
                        for _ in range(rep):
                            all_lens[idx] = 0
                            idx += 1

                if all_lens[256] == 0:
                    raise _reject_corrupt("missing end-of-block symbol 256")
                dyn_lt.build(
                    Span(all_lens).unsafe_subspan(offset=0, length=hlit), hlit
                )
                dyn_dt.build(
                    Span(all_lens).unsafe_subspan(offset=hlit, length=hdist),
                    hdist,
                )

            var len_base = materialize[_LEN_BASE]()
            var len_extra = materialize[_LEN_EXTRA]()
            var dist_base = materialize[_DIST_BASE]()
            var dist_extra = materialize[_DIST_EXTRA]()

            while True:
                var sym = dyn_lt.decode(br) if use_dyn else fixed_lt.decode(br)
                if sym < 256:
                    _check_bomb_limits(len(out) + 1, basis, limits)
                    out.push(UInt8(sym))
                elif sym == 256:
                    break
                else:
                    var lidx = sym - 257
                    if lidx < 0 or lidx >= 29:
                        raise _reject_corrupt("invalid length symbol")
                    var match_len = len_base[lidx] + br.read_bits(
                        len_extra[lidx]
                    )
                    var dsym = dyn_dt.decode(
                        br
                    ) if use_dyn else fixed_dt.decode(br)
                    if dsym < 0 or dsym >= 30:
                        raise _reject_corrupt("invalid distance symbol")
                    var dist = dist_base[dsym] + br.read_bits(dist_extra[dsym])
                    var cur_len = len(out)
                    if dist <= 0 or dist > cur_len:
                        raise _reject_corrupt("distance exceeds output window")
                    _check_bomb_limits(cur_len + match_len, basis, limits)

                    out.reserve(match_len)
                    if dist == 1:
                        var b = out[cur_len - 1]
                        for _ in range(match_len):
                            out.push(b)
                    elif dist >= match_len:
                        var src_off = cur_len - dist
                        for k in range(match_len):
                            out.push(out[src_off + k])
                    else:
                        var src_off = cur_len - dist
                        for k in range(match_len):
                            out.push(out[src_off + k])

        br.align_byte()
        var consumed = br.byte_pos()
        return (out^.freeze(), consumed)

    @staticmethod
    def decode(
        compressed: Span[UInt8, _],
        limits: DecompressionLimits = DecompressionLimits(),
    ) raises Rejection -> Bytes:
        var out, _ = Self.decode_with_consumed(compressed, limits)
        return out^


# ===-----------------------------------------------------------------------===#
# Length-Limited Canonical Huffman Builder (Package-Merge)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _PmNode(Copyable, Defaultable, Movable, TrivialRegisterPassable):
    var weight: UInt64
    var sym: Int16
    var left: Int32
    var right: Int32

    @inline(.always)
    def __init__(out self):
        self.weight = 0
        self.sym = -1
        self.left = -1
        self.right = -1


def _build_limited_huffman_lengths[
    N: Int
](
    freqs: Span[UInt32, _],
    num_syms: Int,
    max_bits: Int,
    mut out_lens: Array[UInt8, N],
    mut st: _DeflateEncoderState,
):
    for i in range(num_syms):
        out_lens[i] = 0

    st.pm_active.clear()
    for i in range(num_syms):
        if freqs[i] > 0:
            st.pm_active.append(i)

    var m = len(st.pm_active)
    if m == 0:
        return
    if m == 1:
        out_lens[st.pm_active[0]] = 1
        return

    # Insertion sort active symbols by (freq, sym) ascending.
    for i in range(1, m):
        var key = st.pm_active[i]
        var kf = freqs[key]
        var j = i - 1
        while j >= 0 and (
            freqs[st.pm_active[j]] > kf
            or (freqs[st.pm_active[j]] == kf and st.pm_active[j] > key)
        ):
            st.pm_active[j + 1] = st.pm_active[j]
            j -= 1
        st.pm_active[j + 1] = key

    # Package-merge from bottom level (max_bits) up to top level (1).
    st.pm_pool.clear()
    st.pm_cur_pkgs.clear()
    st.pm_merged.clear()

    for lvl in range(max_bits):
        st.pm_singletons.clear()
        for i in range(m):
            var idx = Int32(len(st.pm_pool))
            var s = st.pm_active[i]
            st.pm_pool.append(_PmNode(UInt64(freqs[s]), Int16(s), -1, -1))
            st.pm_singletons.append(idx)

        # Merge sorted singletons and sorted cur_pkgs.
        st.pm_merged.clear()
        var si = 0
        var pi = 0
        while si < len(st.pm_singletons) and pi < len(st.pm_cur_pkgs):
            var s_idx = st.pm_singletons[si]
            var p_idx = st.pm_cur_pkgs[pi]
            if st.pm_pool[Int(s_idx)].weight <= st.pm_pool[Int(p_idx)].weight:
                st.pm_merged.append(s_idx)
                si += 1
            else:
                st.pm_merged.append(p_idx)
                pi += 1
        while si < len(st.pm_singletons):
            st.pm_merged.append(st.pm_singletons[si])
            si += 1
        while pi < len(st.pm_cur_pkgs):
            st.pm_merged.append(st.pm_cur_pkgs[pi])
            pi += 1

        if lvl == max_bits - 1:
            break

        st.pm_cur_pkgs.clear()
        var k = 0
        while k + 1 < len(st.pm_merged):
            var l_idx = st.pm_merged[k]
            var r_idx = st.pm_merged[k + 1]
            var w = (
                st.pm_pool[Int(l_idx)].weight + st.pm_pool[Int(r_idx)].weight
            )
            var p_idx = Int32(len(st.pm_pool))
            st.pm_pool.append(_PmNode(w, -1, l_idx, r_idx))
            st.pm_cur_pkgs.append(p_idx)
            k += 2

    var take = 2 * m - 2
    st.pm_stack.clear()
    for i in range(take):
        st.pm_stack.append(st.pm_merged[i])

    while len(st.pm_stack) > 0:
        var nid = Int(st.pm_stack.pop())
        var node = st.pm_pool[nid]
        if node.sym >= 0:
            out_lens[Int(node.sym)] += 1
        else:
            st.pm_stack.append(node.left)
            st.pm_stack.append(node.right)


def _assign_canonical_codes[
    N: Int
](lengths: Span[UInt8, _], num_syms: Int, mut out_codes: Array[UInt32, N],):
    var bl_count = Array[UInt32, 16](fill=UInt32(0))
    for i in range(num_syms):
        out_codes[i] = 0
        var l = Int(lengths[i])
        if l > 0:
            bl_count[l] += 1

    var next_code = Array[UInt32, 16](fill=UInt32(0))
    var code: UInt32 = 0
    for bits in range(1, 16):
        code = (code + bl_count[bits - 1]) << UInt32(1)
        next_code[bits] = code

    for i in range(num_syms):
        var l = Int(lengths[i])
        if l > 0:
            out_codes[i] = _bit_reverse(next_code[l], l)
            next_code[l] += 1


# ===-----------------------------------------------------------------------===#
# RFC 1951 DEFLATE Encoder (LZ77 Hash-Chain + Stored/Fixed/Dynamic Blocks)
# ===-----------------------------------------------------------------------===#


comptime _LZ_WINDOW: Int = 32768
comptime _LZ_WINDOW_MASK: Int = _LZ_WINDOW - 1
comptime _LZ_HASH_SIZE: Int = 32768
comptime _LZ_HASH_MASK: Int = _LZ_HASH_SIZE - 1
comptime _LZ_MAX_CHAIN: Int = 32
comptime _LZ_MIN_MATCH: Int = 3
comptime _LZ_MAX_MATCH: Int = 258
comptime _BLOCK_MAX_TOKENS: Int = 16384


@fieldwise_init
struct _LzToken(Copyable, Defaultable, Movable, TrivialRegisterPassable):
    var lit_or_len: UInt16  # 0..255 literal, 257..285 length code
    var dist: UInt16  # 0 for literal, 1..32768 for match
    var raw_len: UInt16  # actual match length 3..258

    @inline(.always)
    def __init__(out self):
        self.lit_or_len = 0
        self.dist = 0
        self.raw_len = 0


@inline(.always)
def _hash3(src: Span[UInt8, _], pos: Int) -> Int:
    var h = (
        (UInt32(src[pos]) << UInt32(10))
        ^ (UInt32(src[pos + 1]) << UInt32(5))
        ^ UInt32(src[pos + 2])
    )
    return Int(h * UInt32(2654435761) >> UInt32(17)) & _LZ_HASH_MASK


@inline(.always)
def _length_to_code(length: Int) -> Int:
    if length == 258:
        return 285
    var len_base = materialize[_LEN_BASE]()
    for i in range(28):
        var next_base = len_base[i + 1]
        if length < next_base:
            return 257 + i
    return 285


@inline(.always)
def _dist_to_code(dist: Int) -> Int:
    if dist <= 4:
        return dist - 1
    var dist_base = materialize[_DIST_BASE]()
    for i in range(4, 29):
        if dist < dist_base[i + 1]:
            return i
    return 29


def _emit_stored_block(mut bw: _BitWriter, src: Span[UInt8, _], is_final: Bool):
    var n = len(src)
    var off = 0
    while True:
        var chunk = n - off
        if chunk > 65535:
            chunk = 65535
        var last = is_final and (off + chunk == n)
        bw.write_bits(UInt32(1 if last else 0), 1)
        bw.write_bits(UInt32(0), 2)
        bw.align_byte()
        bw.write_u16_le(UInt16(chunk))
        bw.write_u16_le(UInt16(chunk ^ 0xFFFF))
        if chunk > 0:
            bw.out.extend(src.unsafe_subspan(offset=off, length=chunk))
        off += chunk
        if off >= n:
            break


struct _DeflateEncoderState(Deinitable, Movable):
    """Reusable LZ77 hash-chain + Huffman scratch buffers (~352 KiB) pooled across responses.
    """

    var head: List[Int32]
    var prev: List[Int32]
    var tokens: List[_LzToken]
    var rle_syms: List[UInt8]
    var rle_extra: List[UInt8]
    var rle_ebits: List[UInt8]
    var pm_active: List[Int]
    var pm_pool: List[_PmNode]
    var pm_cur_pkgs: List[Int32]
    var pm_singletons: List[Int32]
    var pm_merged: List[Int32]
    var pm_stack: List[Int32]

    def __init__(out self):
        self.head = List[Int32]()
        self.head.resize(_LZ_HASH_SIZE, Int32(-1))
        self.prev = List[Int32]()
        self.prev.resize(_LZ_WINDOW, Int32(-1))
        self.tokens = List[_LzToken](capacity=_BLOCK_MAX_TOKENS)
        self.rle_syms = List[UInt8](capacity=320)
        self.rle_extra = List[UInt8](capacity=320)
        self.rle_ebits = List[UInt8](capacity=320)
        self.pm_active = List[Int](capacity=288)
        self.pm_pool = List[_PmNode](capacity=288 * 16)
        self.pm_cur_pkgs = List[Int32](capacity=288)
        self.pm_singletons = List[Int32](capacity=288)
        self.pm_merged = List[Int32](capacity=576)
        self.pm_stack = List[Int32](capacity=576)

    @inline(.always)
    def reset_lz(mut self):
        var hptr = self.head.unsafe_ptr()
        for i in range(_LZ_HASH_SIZE):
            hptr.unsafe_offset(i)[] = Int32(-1)
        self.tokens.clear()


struct _DeflateEncoderPool(Deinitable, Movable, Send):
    """Lock-free, TSan-clean pool of up to 4 reusable `_DeflateEncoderState` instances.
    """

    comptime _SLOTS: Int = 4

    var _slots: Array[UInt64, 4]

    def __init__(out self):
        self._slots = Array[UInt64, 4](fill=UInt64(0))

    def acquire(
        mut self,
    ) -> MutPointer[_DeflateEncoderState, MutUntrackedOrigin]:
        for i in range(Self._SLOTS):
            var sptr = MutPointer(to=self._slots[i]).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            var cur = Atomic.load[ordering=Ordering.relaxed](sptr)
            if cur != UInt64(0):
                if Atomic.compare_exchange[
                    success_ordering=Ordering.acquire,
                    failure_ordering=Ordering.relaxed,
                ](sptr, cur, UInt64(0)):
                    return MutPointer[_DeflateEncoderState, MutUntrackedOrigin](
                        unsafe_from_address=Int(cur)
                    )
        var a = alloc(Layout[_DeflateEncoderState].single())
        var ptr = a^.unsafe_leak()
        ptr.unsafe_write(_DeflateEncoderState())
        return ptr

    def release(
        mut self, ptr: MutPointer[_DeflateEncoderState, MutUntrackedOrigin]
    ):
        var addr = UInt64(Int(ptr))
        for i in range(Self._SLOTS):
            var sptr = MutPointer(to=self._slots[i]).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            var expected = UInt64(0)
            if Atomic.compare_exchange[
                success_ordering=Ordering.release,
                failure_ordering=Ordering.relaxed,
            ](sptr, expected, addr):
                return
        ptr.unsafe_deinit_pointee()
        dealloc(
            Allocation[_DeflateEncoderState](
                unsafe_owned_ptr=ptr,
                layout=Layout[_DeflateEncoderState].single(),
            )
        )

    def __deinit__(deinit self):
        for i in range(Self._SLOTS):
            var sptr = MutPointer(to=self._slots[i]).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            var cur = Atomic.load[ordering=Ordering.acquire](sptr)
            if cur != UInt64(0):
                var ptr = MutPointer[_DeflateEncoderState, MutUntrackedOrigin](
                    unsafe_from_address=Int(cur)
                )
                ptr.unsafe_deinit_pointee()
                dealloc(
                    Allocation[_DeflateEncoderState](
                        unsafe_owned_ptr=ptr,
                        layout=Layout[_DeflateEncoderState].single(),
                    )
                )


def _emit_block(
    mut bw: _BitWriter,
    src: Span[UInt8, _],
    block_start: Int,
    block_end: Int,
    mut st: _DeflateEncoderState,
    lit_freqs: Span[UInt32, _],
    dist_freqs: Span[UInt32, _],
    is_final: Bool,
):
    var raw_len = block_end - block_start
    if raw_len <= 16:
        _emit_stored_block(
            bw, src.unsafe_subspan(offset=block_start, length=raw_len), is_final
        )
        return

    var len_base = materialize[_LEN_BASE]()
    var len_extra = materialize[_LEN_EXTRA]()
    var dist_base = materialize[_DIST_BASE]()
    var dist_extra = materialize[_DIST_EXTRA]()
    var cl_ord = materialize[_CL_ORDER]()

    # 1. Fixed Huffman bit size
    var fixed_bits = 3
    for s in range(286):
        var f = Int(lit_freqs[s])
        if f == 0:
            continue
        var b = 8
        if s >= 144 and s <= 255:
            b = 9
        elif s >= 256 and s <= 279:
            b = 7
        fixed_bits += f * b
        if s >= 257 and s <= 285:
            fixed_bits += f * len_extra[s - 257]
    for d in range(30):
        var f = Int(dist_freqs[d])
        if f > 0:
            fixed_bits += f * (5 + dist_extra[d])

    # 2. Dynamic Huffman lengths + codes
    var lit_lens = Array[UInt8, 286](fill=UInt8(0))
    var dist_lens = Array[UInt8, 30](fill=UInt8(0))
    _build_limited_huffman_lengths(lit_freqs, 286, 15, lit_lens, st)
    _build_limited_huffman_lengths(dist_freqs, 30, 15, dist_lens, st)

    var hlit = 286
    while hlit > 257 and lit_lens[hlit - 1] == 0:
        hlit -= 1
    var hdist = 30
    while hdist > 1 and dist_lens[hdist - 1] == 0:
        hdist -= 1

    # RLE encode lit_lens[0..hlit) + dist_lens[0..hdist)
    var combined = Array[UInt8, 316](fill=UInt8(0))
    for i in range(hlit):
        combined[i] = lit_lens[i]
    for i in range(hdist):
        combined[hlit + i] = dist_lens[i]

    var total_l = hlit + hdist
    st.rle_syms.clear()
    st.rle_extra.clear()
    st.rle_ebits.clear()
    var cl_freqs = Array[UInt32, 19](fill=UInt32(0))

    var ci = 0
    while ci < total_l:
        var v = combined[ci]
        var run = 1
        while ci + run < total_l and combined[ci + run] == v:
            run += 1
        if v == 0:
            while run >= 11:
                var take = run if run <= 138 else 138
                st.rle_syms.append(18)
                st.rle_extra.append(UInt8(take - 11))
                st.rle_ebits.append(7)
                cl_freqs[18] += 1
                ci += take
                run -= take
            if run >= 3:
                st.rle_syms.append(17)
                st.rle_extra.append(UInt8(run - 3))
                st.rle_ebits.append(3)
                cl_freqs[17] += 1
                ci += run
                run = 0
            while run > 0:
                st.rle_syms.append(0)
                st.rle_extra.append(0)
                st.rle_ebits.append(0)
                cl_freqs[0] += 1
                ci += 1
                run -= 1
        else:
            st.rle_syms.append(v)
            st.rle_extra.append(0)
            st.rle_ebits.append(0)
            cl_freqs[Int(v)] += 1
            ci += 1
            run -= 1
            while run >= 3:
                var take = run if run <= 6 else 6
                st.rle_syms.append(16)
                st.rle_extra.append(UInt8(take - 3))
                st.rle_ebits.append(2)
                cl_freqs[16] += 1
                ci += take
                run -= take
            while run > 0:
                st.rle_syms.append(v)
                st.rle_extra.append(0)
                st.rle_ebits.append(0)
                cl_freqs[Int(v)] += 1
                ci += 1
                run -= 1

    var cl_lens = Array[UInt8, 19](fill=UInt8(0))
    _build_limited_huffman_lengths(Span(cl_freqs), 19, 7, cl_lens, st)
    var hclen = 19
    while hclen > 4 and cl_lens[cl_ord[hclen - 1]] == 0:
        hclen -= 1

    var dyn_bits = 3 + 5 + 5 + 4 + hclen * 3
    for i in range(19):
        dyn_bits += Int(cl_freqs[i]) * Int(cl_lens[i])
    for i in range(len(st.rle_syms)):
        dyn_bits += Int(st.rle_ebits[i])
    for s in range(hlit):
        var f = Int(lit_freqs[s])
        if f > 0:
            dyn_bits += f * Int(lit_lens[s])
            if s >= 257 and s <= 285:
                dyn_bits += f * len_extra[s - 257]
    for d in range(hdist):
        var f = Int(dist_freqs[d])
        if f > 0:
            dyn_bits += f * (Int(dist_lens[d]) + dist_extra[d])

    var stored_chunks = (raw_len + 65534) // 65535
    if stored_chunks == 0:
        stored_chunks = 1
    var stored_bits = (raw_len + stored_chunks * 5) * 8 + 7

    if stored_bits <= fixed_bits and stored_bits <= dyn_bits:
        _emit_stored_block(
            bw, src.unsafe_subspan(offset=block_start, length=raw_len), is_final
        )
        return

    if dyn_bits < fixed_bits:
        bw.write_bits(UInt32(1 if is_final else 0), 1)
        bw.write_bits(UInt32(2), 2)
        bw.write_bits(UInt32(hlit - 257), 5)
        bw.write_bits(UInt32(hdist - 1), 5)
        bw.write_bits(UInt32(hclen - 4), 4)
        for i in range(hclen):
            bw.write_bits(UInt32(cl_lens[cl_ord[i]]), 3)

        var cl_codes = Array[UInt32, 19](fill=UInt32(0))
        _assign_canonical_codes(Span(cl_lens), 19, cl_codes)
        for i in range(len(st.rle_syms)):
            var cs = Int(st.rle_syms[i])
            bw.write_bits(cl_codes[cs], Int(cl_lens[cs]))
            if st.rle_ebits[i] > 0:
                bw.write_bits(UInt32(st.rle_extra[i]), Int(st.rle_ebits[i]))

        var lit_codes = Array[UInt32, 286](fill=UInt32(0))
        var dist_codes = Array[UInt32, 30](fill=UInt32(0))
        _assign_canonical_codes(Span(lit_lens), hlit, lit_codes)
        _assign_canonical_codes(Span(dist_lens), hdist, dist_codes)

        for i in range(len(st.tokens)):
            var tok = st.tokens[i]
            if tok.dist == 0:
                var sym = Int(tok.lit_or_len)
                bw.write_bits(lit_codes[sym], Int(lit_lens[sym]))
            else:
                var lsym = Int(tok.lit_or_len)
                var lidx = lsym - 257
                bw.write_bits(lit_codes[lsym], Int(lit_lens[lsym]))
                if len_extra[lidx] > 0:
                    bw.write_bits(
                        UInt32(Int(tok.raw_len) - len_base[lidx]),
                        len_extra[lidx],
                    )
                var dsym = _dist_to_code(Int(tok.dist))
                bw.write_bits(dist_codes[dsym], Int(dist_lens[dsym]))
                if dist_extra[dsym] > 0:
                    bw.write_bits(
                        UInt32(Int(tok.dist) - dist_base[dsym]),
                        dist_extra[dsym],
                    )
        bw.write_bits(lit_codes[256], Int(lit_lens[256]))
    else:
        # Fixed Huffman (precomputed comptime tables)
        bw.write_bits(UInt32(1 if is_final else 0), 1)
        bw.write_bits(UInt32(1), 2)
        ref fix_lens = global_constant[_FIXED_ENC_LENS]()
        ref fix_codes = global_constant[_FIXED_ENC_CODES]()

        for i in range(len(st.tokens)):
            var tok = st.tokens[i]
            if tok.dist == 0:
                var sym = Int(tok.lit_or_len)
                bw.write_bits(fix_codes[sym], Int(fix_lens[sym]))
            else:
                var lsym = Int(tok.lit_or_len)
                var lidx = lsym - 257
                bw.write_bits(fix_codes[lsym], Int(fix_lens[lsym]))
                if len_extra[lidx] > 0:
                    bw.write_bits(
                        UInt32(Int(tok.raw_len) - len_base[lidx]),
                        len_extra[lidx],
                    )
                var dsym = _dist_to_code(Int(tok.dist))
                bw.write_bits(_bit_reverse(UInt32(dsym), 5), 5)
                if dist_extra[dsym] > 0:
                    bw.write_bits(
                        UInt32(Int(tok.dist) - dist_base[dsym]),
                        dist_extra[dsym],
                    )
        bw.write_bits(fix_codes[256], Int(fix_lens[256]))


def _emit_final_empty_block(mut bw: _BitWriter):
    """Emits a final empty stored DEFLATE block (`BFINAL=1, BTYPE=00, LEN=0`) and aligns to byte boundary.
    """
    bw.write_bits(UInt32(1), 1)
    bw.write_bits(UInt32(0), 2)
    bw.align_byte()
    bw.write_u16_le(UInt16(0))
    bw.write_u16_le(UInt16(0xFFFF))


struct DeflateEncoder:
    """Pure-Mojo RFC 1951 DEFLATE encoder (LZ77 hash chains + Stored/Fixed/Dynamic blocks).
    """

    @staticmethod
    def encode_chunk_into_with_state(
        src: Span[UInt8, _],
        mut bw: _BitWriter,
        mut st: _DeflateEncoderState,
        is_final: Bool = True,
    ):
        var n = len(src)
        if n == 0:
            if is_final:
                _emit_stored_block(bw, src, is_final=True)
            return
        if n <= 16:
            _emit_stored_block(bw, src, is_final=is_final)
            return

        st.reset_lz()
        var lit_freqs = Array[UInt32, 286](fill=UInt32(0))
        var dist_freqs = Array[UInt32, 30](fill=UInt32(0))

        var block_start = 0
        var pos = 0

        while pos < n:
            var best_len = 0
            var best_dist = 0
            if pos + _LZ_MIN_MATCH <= n:
                var h = _hash3(src, pos)
                var cur = Int(st.head[h])
                st.prev[pos & _LZ_WINDOW_MASK] = Int32(cur)
                st.head[h] = Int32(pos)

                var max_len = n - pos
                if max_len > _LZ_MAX_MATCH:
                    max_len = _LZ_MAX_MATCH
                var chain = 0
                while cur >= 0 and chain < _LZ_MAX_CHAIN:
                    var dist = pos - cur
                    if dist <= 0 or dist > _LZ_WINDOW:
                        break
                    if (
                        best_len == 0
                        or src[cur + best_len] == src[pos + best_len]
                    ):
                        if (
                            src[cur] == src[pos]
                            and src[cur + 1] == src[pos + 1]
                            and src[cur + 2] == src[pos + 2]
                        ):
                            var mlen = 3
                            while (
                                mlen < max_len
                                and src[cur + mlen] == src[pos + mlen]
                            ):
                                mlen += 1
                            if mlen > best_len:
                                best_len = mlen
                                best_dist = dist
                                if best_len == max_len:
                                    break
                    cur = Int(st.prev[cur & _LZ_WINDOW_MASK])
                    chain += 1

            if best_len >= _LZ_MIN_MATCH:
                var lsym = _length_to_code(best_len)
                var dsym = _dist_to_code(best_dist)
                st.tokens.append(
                    _LzToken(UInt16(lsym), UInt16(best_dist), UInt16(best_len))
                )
                lit_freqs[lsym] += 1
                dist_freqs[dsym] += 1
                # Insert skipped positions into hash table
                var end_match = pos + best_len
                pos += 1
                while pos < end_match:
                    if pos + _LZ_MIN_MATCH <= n:
                        var h2 = _hash3(src, pos)
                        st.prev[pos & _LZ_WINDOW_MASK] = st.head[h2]
                        st.head[h2] = Int32(pos)
                    pos += 1
            else:
                var b = src[pos]
                st.tokens.append(_LzToken(UInt16(b), 0, 0))
                lit_freqs[Int(b)] += 1
                pos += 1

            if len(st.tokens) >= _BLOCK_MAX_TOKENS and pos < n:
                lit_freqs[256] = 1
                _emit_block(
                    bw,
                    src,
                    block_start,
                    pos,
                    st,
                    Span(lit_freqs),
                    Span(dist_freqs),
                    is_final=False,
                )
                st.tokens.clear()
                for i in range(286):
                    lit_freqs[i] = 0
                for i in range(30):
                    dist_freqs[i] = 0
                block_start = pos

        lit_freqs[256] = 1
        _emit_block(
            bw,
            src,
            block_start,
            n,
            st,
            Span(lit_freqs),
            Span(dist_freqs),
            is_final=is_final,
        )

    @staticmethod
    def encode_into_with_state(
        src: Span[UInt8, _], mut bw: _BitWriter, mut st: _DeflateEncoderState
    ):
        Self.encode_chunk_into_with_state(src, bw, st, is_final=True)

    @staticmethod
    def encode_into(src: Span[UInt8, _], mut bw: _BitWriter):
        var st = _DeflateEncoderState()
        Self.encode_into_with_state(src, bw, st)

    @staticmethod
    def encode(src: Span[UInt8, _]) -> Bytes:
        var est = len(src) // 2 + 32
        if est < 64:
            est = 64
        var bw = _BitWriter(capacity=est)
        Self.encode_into(src, bw)
        bw.align_byte()
        return bw^.finish()


# ===-----------------------------------------------------------------------===#
# RFC 1952 Gzip & RFC 1950 Zlib Encoders / Decoders
# ===-----------------------------------------------------------------------===#


struct GzipEncoder:
    """Pure-Mojo RFC 1952 gzip encoder."""

    @staticmethod
    def encode_with_state(
        src: Span[UInt8, _], mut st: _DeflateEncoderState
    ) -> Bytes:
        var est = len(src) // 2 + 64
        if est < 64:
            est = 64
        var bw = _BitWriter(capacity=est)
        # 10-byte RFC 1952 header: ID1, ID2, CM=8, FLG=0, MTIME=0, XFL=0, OS=255
        bw.out.push(0x1F)
        bw.out.push(0x8B)
        bw.out.push(0x08)
        bw.out.push(0x00)
        bw.write_u32_le(UInt32(0))
        bw.out.push(0x00)
        bw.out.push(0xFF)

        DeflateEncoder.encode_into_with_state(src, bw, st)
        bw.align_byte()

        var sum = crc32(src)
        bw.write_u32_le(sum)
        bw.write_u32_le(UInt32(len(src) & 0xFFFFFFFF))
        return bw^.finish()

    @staticmethod
    def encode(src: Span[UInt8, _]) -> Bytes:
        var st = _DeflateEncoderState()
        return Self.encode_with_state(src, st)


struct GzipDecoder:
    """Pure-Mojo RFC 1952 gzip decoder with strict header, CRC-32, ISIZE, and bomb checks.
    """

    @staticmethod
    def decode(
        data: Span[UInt8, _],
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises Rejection -> Bytes:
        var n = len(data)
        if n > limits.max_compressed_bytes:
            raise _reject_bomb()
        if n < 18:
            raise _reject_corrupt("gzip payload too short")
        if data[0] != 0x1F or data[1] != 0x8B or data[2] != 0x08:
            raise _reject_corrupt("invalid gzip header")
        var flg = data[3]
        if (flg & 0xE0) != 0:
            raise _reject_corrupt("reserved gzip flags set")

        var pos = 10
        if (flg & 0x04) != 0:  # FEXTRA
            if pos + 2 > n:
                raise _reject_corrupt("truncated gzip FEXTRA")
            var xlen = Int(data[pos]) | (Int(data[pos + 1]) << 8)
            pos += 2 + xlen
            if pos > n:
                raise _reject_corrupt("truncated gzip FEXTRA payload")
        if (flg & 0x08) != 0:  # FNAME
            while pos < n and data[pos] != 0:
                pos += 1
            if pos >= n:
                raise _reject_corrupt("unterminated gzip FNAME")
            pos += 1
        if (flg & 0x10) != 0:  # FCOMMENT
            while pos < n and data[pos] != 0:
                pos += 1
            if pos >= n:
                raise _reject_corrupt("unterminated gzip FCOMMENT")
            pos += 1
        if (flg & 0x02) != 0:  # FHCRC
            if pos + 2 > n:
                raise _reject_corrupt("truncated gzip FHCRC")
            var expected_hcrc = UInt32(data[pos]) | (
                UInt32(data[pos + 1]) << UInt32(8)
            )
            var actual_hcrc = crc32(
                data.unsafe_subspan(offset=0, length=pos)
            ) & UInt32(0xFFFF)
            if expected_hcrc != actual_hcrc:
                raise _reject_corrupt("gzip header CRC mismatch")
            pos += 2

        if pos + 8 > n:
            raise _reject_corrupt("truncated gzip trailer")

        var deflate_span = data.unsafe_subspan(offset=pos, length=n - 8 - pos)
        var basis = compressed_basis if compressed_basis >= 0 else n
        var out, consumed = DeflateDecoder.decode_with_consumed(
            deflate_span, limits, compressed_basis=basis
        )
        if consumed != len(deflate_span):
            raise _reject_corrupt("trailing bytes before gzip trailer")

        var tr = n - 8
        var exp_crc = (
            UInt32(data[tr])
            | (UInt32(data[tr + 1]) << UInt32(8))
            | (UInt32(data[tr + 2]) << UInt32(16))
            | (UInt32(data[tr + 3]) << UInt32(24))
        )
        var exp_isize = (
            UInt32(data[tr + 4])
            | (UInt32(data[tr + 5]) << UInt32(8))
            | (UInt32(data[tr + 6]) << UInt32(16))
            | (UInt32(data[tr + 7]) << UInt32(24))
        )
        var act_crc = crc32(out.as_span())
        if act_crc != exp_crc:
            raise _reject_corrupt("gzip CRC-32 mismatch")
        if UInt32(len(out) & 0xFFFFFFFF) != exp_isize:
            raise _reject_corrupt("gzip ISIZE mismatch")
        return out^


struct ZlibEncoder:
    """Pure-Mojo RFC 1950 zlib encoder (used for HTTP `Content-Encoding: deflate`).
    """

    @staticmethod
    def encode_with_state(
        src: Span[UInt8, _], mut st: _DeflateEncoderState
    ) -> Bytes:
        var est = len(src) // 2 + 48
        if est < 48:
            est = 48
        var bw = _BitWriter(capacity=est)
        # CMF=0x78 (CM=8, CINFO=7), FLG=0x9C -> (0x78*256 + 0x9C) % 31 == 0
        bw.out.push(0x78)
        bw.out.push(0x9C)

        DeflateEncoder.encode_into_with_state(src, bw, st)
        bw.align_byte()

        bw.write_u32_be(adler32(src))
        return bw^.finish()

    @staticmethod
    def encode(src: Span[UInt8, _]) -> Bytes:
        var st = _DeflateEncoderState()
        return Self.encode_with_state(src, st)


struct ZlibDecoder:
    """Pure-Mojo RFC 1950 zlib decoder with Adler-32 and bomb checks."""

    @staticmethod
    def decode(
        data: Span[UInt8, _],
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises Rejection -> Bytes:
        var n = len(data)
        if n > limits.max_compressed_bytes:
            raise _reject_bomb()
        if n < 6:
            raise _reject_corrupt("zlib payload too short")
        var cmf = Int(data[0])
        var flg = Int(data[1])
        if ((cmf << 8) | flg) % 31 != 0:
            raise _reject_corrupt("invalid zlib header checksum")
        if (cmf & 0x0F) != 8:
            raise _reject_corrupt("unsupported zlib compression method")
        if (cmf >> 4) > 7:
            raise _reject_corrupt("invalid zlib window size")
        if (flg & 0x20) != 0:
            raise _reject_corrupt("preset zlib dictionary not supported")

        var deflate_span = data.unsafe_subspan(offset=2, length=n - 6)
        var basis = compressed_basis if compressed_basis >= 0 else n
        var out, consumed = DeflateDecoder.decode_with_consumed(
            deflate_span, limits, compressed_basis=basis
        )
        if consumed != len(deflate_span):
            raise _reject_corrupt("trailing bytes before zlib trailer")

        var tr = n - 4
        var exp_adler = (
            (UInt32(data[tr]) << UInt32(24))
            | (UInt32(data[tr + 1]) << UInt32(16))
            | (UInt32(data[tr + 2]) << UInt32(8))
            | UInt32(data[tr + 3])
        )
        var act_adler = adler32(out.as_span())
        if act_adler != exp_adler:
            raise _reject_corrupt("zlib Adler-32 mismatch")
        return out^


# ===-----------------------------------------------------------------------===#
# HTTP Negotiation & Header Helpers (Backed by `perno_http.spi`)
# ===-----------------------------------------------------------------------===#


comptime _ENC_NONE: UInt8 = 0
comptime _ENC_GZIP: UInt8 = 1
comptime _ENC_DEFLATE: UInt8 = 2
comptime _ENC_IDENTITY: UInt8 = 3


def _negotiate_encoding(
    req_headers: HeaderMap, enable_gzip: Bool, enable_deflate: Bool
) -> UInt8:
    if not enable_gzip and not enable_deflate:
        return _ENC_NONE
    var ae_vals = List[Bytes]()
    req_headers.get_all_into(HeaderId.ACCEPT_ENCODING, ae_vals)
    if len(ae_vals) == 0:
        return _ENC_NONE

    var q_gzip = -1
    var q_deflate = -1
    var q_identity = -1
    var q_star = -1

    for h_idx in range(len(ae_vals)):
        var prefs = parse_accept_encoding(ae_vals[h_idx].as_span())
        for i in range(len(prefs)):
            var enc = prefs[i].encoding.as_span()
            var q = Int(prefs[i].q_milli)
            if ascii_eq_ignore_case(enc, "gzip") or ascii_eq_ignore_case(
                enc, "x-gzip"
            ):
                if q > q_gzip or (q == 0 and q_gzip < 0):
                    q_gzip = q
            elif ascii_eq_ignore_case(enc, "deflate"):
                if q > q_deflate or (q == 0 and q_deflate < 0):
                    q_deflate = q
            elif ascii_eq_ignore_case(enc, "identity"):
                if q > q_identity or (q == 0 and q_identity < 0):
                    q_identity = q
            elif len(enc) == 1 and enc[0] == UInt8(ord("*")):
                if q > q_star or (q == 0 and q_star < 0):
                    q_star = q

    var eff_gzip = q_gzip if q_gzip >= 0 else (q_star if q_star >= 0 else 0)
    var eff_deflate = q_deflate if q_deflate >= 0 else (
        q_star if q_star >= 0 else 0
    )
    var eff_id = q_identity if q_identity >= 0 else (
        q_star if q_star >= 0 else 1
    )

    if not enable_gzip:
        eff_gzip = 0
    if not enable_deflate:
        eff_deflate = 0

    if eff_gzip == 0 and eff_deflate == 0:
        return _ENC_NONE
    if eff_gzip >= eff_deflate and eff_gzip >= eff_id and eff_gzip > 0:
        return _ENC_GZIP
    if eff_deflate > eff_gzip and eff_deflate >= eff_id and eff_deflate > 0:
        return _ENC_DEFLATE
    return _ENC_NONE


def _is_compressible_content_type(headers: HeaderMap) -> Bool:
    var ct_opt = headers.get_span(HeaderId.CONTENT_TYPE)
    if not ct_opt:
        return True
    var ct_raw = ct_opt.value()
    var semi = len(ct_raw)
    for i in range(len(ct_raw)):
        if ct_raw[i] == UInt8(ord(";")):
            semi = i
            break
    var ct = trim_ows(ct_raw.unsafe_subspan(offset=0, length=semi))
    if len(ct) == 0:
        return True
    if ascii_eq_ignore_case(ct, "text/event-stream"):
        return False
    if ascii_eq_ignore_case(ct, "image/svg+xml"):
        return True
    if (
        ascii_starts_with_ignore_case(ct, "image/")
        or ascii_starts_with_ignore_case(ct, "video/")
        or ascii_starts_with_ignore_case(ct, "audio/")
    ):
        return False
    if (
        ascii_eq_ignore_case(ct, "application/zip")
        or ascii_eq_ignore_case(ct, "application/gzip")
        or ascii_eq_ignore_case(ct, "application/x-gzip")
        or ascii_eq_ignore_case(ct, "application/zstd")
        or ascii_eq_ignore_case(ct, "application/x-bzip2")
        or ascii_eq_ignore_case(ct, "application/x-xz")
        or ascii_eq_ignore_case(ct, "application/pdf")
        or ascii_eq_ignore_case(ct, "font/woff")
        or ascii_eq_ignore_case(ct, "font/woff2")
    ):
        return False
    return True


def _append_vary_accept_encoding(mut headers: HeaderMap):
    var vary_vals = List[Bytes]()
    headers.get_all_into(HeaderId.VARY, vary_vals)
    for i in range(len(vary_vals)):
        var sp = vary_vals[i].as_span()
        var n = len(sp)
        var pos = 0
        while pos <= n:
            var comma = pos
            while comma < n and sp[comma] != UInt8(ord(",")):
                comma += 1
            var tok = trim_ows(
                sp.unsafe_subspan(offset=pos, length=comma - pos)
            )
            if ascii_eq_ignore_case(tok, "accept-encoding") or (
                len(tok) == 1 and tok[0] == UInt8(ord("*"))
            ):
                return
            pos = comma + 1
    headers.append_validated(
        HeaderId.VARY, Bytes(), Bytes.from_static("Accept-Encoding")
    )


def _weaken_etag(mut headers: HeaderMap):
    var etag_opt = headers.get_span(HeaderId.ETAG)
    if not etag_opt:
        return
    var weakened = weaken_etag(etag_opt.value())
    try:
        headers.insert(HeaderId.ETAG, weakened^)
    except:
        pass


def _write_uint_bytes(val: Int) -> Bytes:
    var s = String(val)
    return Bytes.copy_from(s.as_bytes())


# ===-----------------------------------------------------------------------===#
# Streaming Response Compression over Tier-1 `BodyChannel`
# ===-----------------------------------------------------------------------===#


struct _CompStreamTrackerInner(Deinitable, not Movable):
    var refcount: Atomic[Int]
    var active: Int
    var shutdown_stop: StopSource
    var wait_notify: UInt64

    def __init__(out self):
        self.refcount = Atomic[Int](1)
        self.active = 0
        self.shutdown_stop = StopSource()
        self.wait_notify = 0


struct _CompStreamTracker(Copyable, Deinitable, Movable, Send):
    """Per-shard tracker draining active streaming compression tasks on `on_shard_shutdown`.
    """

    var _ptr: MutPointer[_CompStreamTrackerInner, MutUntrackedOrigin]

    def __init__(out self):
        var a = alloc(Layout[_CompStreamTrackerInner].single())
        var p = a^.unsafe_leak()

        def _mk() -> _CompStreamTrackerInner:
            return _CompStreamTrackerInner()

        p.unsafe_write(init_with=_mk)
        self._ptr = p

    @inline(.always)
    def __init__(out self, *, copy: Self):
        _ = copy._ptr[].refcount.fetch_add[ordering=Ordering.relaxed](1)
        self._ptr = copy._ptr

    @inline(.always)
    def __init__(out self, *, deinit move: Self):
        self._ptr = move._ptr

    def __deinit__(deinit self):
        var prev = self._ptr[].refcount.fetch_sub(1)
        if prev == 1:
            self._ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[_CompStreamTrackerInner](
                    unsafe_owned_ptr=self._ptr,
                    layout=Layout[_CompStreamTrackerInner].single(),
                )
            )

    @inline(.always)
    def stop_token(self) -> StopToken:
        return self._ptr[].shutdown_stop.token()

    @inline(.always)
    def begin_producer(self):
        self._ptr[].active += 1

    @inline(.always)
    def end_producer(self):
        ref inner = self._ptr[]
        if inner.active > 0:
            inner.active -= 1
        if inner.active == 0 and inner.wait_notify != 0:
            var nptr = MutPointer[LocalNotify, MutUntrackedOrigin](
                unsafe_from_address=Int(inner.wait_notify)
            )
            nptr[].notify_all()

    @inline(.always)
    def request_shutdown(self, mut worker: WorkerHandle):
        _ = self._ptr[].shutdown_stop.request_stop(worker)

    def wait_all[I: Io](self, mut io: I):
        ref inner = self._ptr[]
        _ = inner.shutdown_stop.request_stop(io.worker())
        if inner.active <= 0:
            return
        var notify = LocalNotify()
        inner.wait_notify = UInt64(Int(Pointer(to=notify)))
        while inner.active > 0:
            try:
                io.async_op(notify.notified())
            except:
                break
        inner.wait_notify = 0


struct _CompStreamTaskBox(Deinitable, not Movable):
    """Heap-boxed state for an incremental `Body.Stream` compression producer fiber.
    """

    var done_node: WaitNode
    var has_payload: Bool
    var sender: MaybeUninit[BodySender]
    var in_stream: MaybeUninit[BodyStream]
    var extra_stop: StopToken
    var chosen: UInt8
    var enc_pool: ArcPointer[_DeflateEncoderPool]
    var tracker: _CompStreamTracker

    def __init__(
        out self,
        var sender: BodySender,
        var in_stream: BodyStream,
        extra_stop: StopToken,
        chosen: UInt8,
        enc_pool: ArcPointer[_DeflateEncoderPool],
        var tracker: _CompStreamTracker,
    ):
        self.done_node = WaitNode()
        self.has_payload = True
        self.sender = MaybeUninit[BodySender](sender^)
        self.in_stream = MaybeUninit[BodyStream](in_stream^)
        self.extra_stop = extra_stop.copy()
        self.chosen = chosen
        self.enc_pool = enc_pool
        self.tracker = tracker^

    def __deinit__(deinit self):
        if self.has_payload:
            self.sender.unsafe_ptr().unsafe_deinit_pointee()
            self.in_stream.unsafe_ptr().unsafe_deinit_pointee()
        forget_deinit(self.sender^)
        forget_deinit(self.in_stream^)


def _on_comp_done_node(
    node_ptr: MutPointer[WaitNode, MutUntrackedOrigin],
    mut worker: WorkerHandle,
):
    _ = worker
    var box_ptr = node_ptr.unsafe_bitcast[_CompStreamTaskBox]()
    var tracker = box_ptr[].tracker.copy()
    box_ptr.unsafe_deinit_pointee()
    dealloc(
        Allocation[_CompStreamTaskBox](
            unsafe_owned_ptr=box_ptr,
            layout=Layout[_CompStreamTaskBox].single(),
        )
    )
    tracker.end_producer()


def _write_stream_header(mut bw: _BitWriter, chosen: UInt8):
    if chosen == _ENC_GZIP:
        bw.out.push(0x1F)
        bw.out.push(0x8B)
        bw.out.push(0x08)
        bw.out.push(0x00)
        bw.write_u32_le(UInt32(0))
        bw.out.push(0x00)
        bw.out.push(0xFF)
    else:
        bw.out.push(0x78)
        bw.out.push(0x9C)


def _compress_stream_producer(
    mut wio: WebIo, raw_arg: MutOpaquePointer[MutUntrackedOrigin]
):
    var box = raw_arg.unsafe_bitcast[_CompStreamTaskBox]()
    var sender = box[].sender.unsafe_ptr().unsafe_take_pointee()
    var in_stream = box[].in_stream.unsafe_ptr().unsafe_take_pointee()
    var extra_stop = box[].extra_stop.copy()
    var chosen = box[].chosen
    var enc_pool = box[].enc_pool
    box[].has_payload = False

    var peer_stop = sender.peer_stop_token()
    var st_ptr = enc_pool[].acquire()
    var bw = _BitWriter(capacity=32768)
    _write_stream_header(bw, chosen)

    var crc: UInt32 = 0
    var total_in: UInt32 = 0
    var adler: UInt32 = 1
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

        if chosen == _ENC_GZIP:
            crc = crc32_update(crc, sp)
            total_in = UInt32(
                (UInt64(total_in) + UInt64(len(sp))) & UInt64(0xFFFFFFFF)
            )
        else:
            adler = adler32_update(adler, sp)

        DeflateEncoder.encode_chunk_into_with_state(
            sp, bw, st_ptr[], is_final=False
        )
        var out_chunk = bw.take_complete_bytes()
        if len(out_chunk) > 0:
            try:
                sender.send_data(wio, out_chunk^, stop_token=extra_stop)
            except:
                aborted = True
                break

    enc_pool[].release(st_ptr)

    if aborted:
        in_stream.abort()
        sender.close()
    elif failed_err:
        in_stream.abort()
        sender.fail(failed_err.unsafe_take())
    else:
        var pending_trailers = in_stream.take_trailers()
        _emit_final_empty_block(bw)
        if chosen == _ENC_GZIP:
            bw.write_u32_le(crc)
            bw.write_u32_le(total_in)
        else:
            bw.write_u32_be(adler)
        var tail = bw.take_complete_bytes()
        var send_ok = True
        if len(tail) > 0:
            try:
                sender.send_data(wio, tail^, stop_token=extra_stop)
            except:
                send_ok = False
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
    chosen: UInt8,
    enc_pool: ArcPointer[_DeflateEncoderPool],
    tok: StopToken,
) -> Body:
    var st_ptr = enc_pool[].acquire()
    var bw = _BitWriter(capacity=16384)
    _write_stream_header(bw, chosen)

    var crc: UInt32 = 0
    var total_in: UInt32 = 0
    var adler: UInt32 = 1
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
        if chosen == _ENC_GZIP:
            crc = crc32_update(crc, sp)
            total_in = UInt32(
                (UInt64(total_in) + UInt64(len(sp))) & UInt64(0xFFFFFFFF)
            )
        else:
            adler = adler32_update(adler, sp)
        DeflateEncoder.encode_chunk_into_with_state(
            sp, bw, st_ptr[], is_final=False
        )
        var out_chunk = bw.take_complete_bytes()
        if len(out_chunk) > 0:
            out_chunks.append(out_chunk^)

    enc_pool[].release(st_ptr)

    if failed_err:
        in_stream.abort()
        var tx, err_body = BodyChannel.create(capacity=1)
        tx.fail(failed_err.unsafe_take())
        return err_body^

    var trailers = in_stream.take_trailers()
    _emit_final_empty_block(bw)
    if chosen == _ENC_GZIP:
        bw.write_u32_le(crc)
        bw.write_u32_le(total_in)
    else:
        bw.write_u32_be(adler)
    var tail = bw.take_complete_bytes()
    if len(tail) > 0:
        out_chunks.append(tail^)
    return Body.stream(BodyStream.from_chunks(out_chunks^, trailers^))


# ===-----------------------------------------------------------------------===#
# CompressionLayer (`gzip`, `deflate`)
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
    Send where conforms_to(S, Send),
    Service,
):
    """Middleware `Service` compressing eligible responses using pure-Mojo gzip/deflate.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _enable_gzip: Bool
    var _enable_deflate: Bool
    var _min_compress_bytes: Int
    var _enc_pool: ArcPointer[_DeflateEncoderPool]
    var _tracker: _CompStreamTracker

    def __init__(
        out self,
        var inner: Self.S,
        enable_gzip: Bool,
        enable_deflate: Bool,
        min_compress_bytes: Int,
    ):
        self._inner = inner^
        self._enable_gzip = enable_gzip
        self._enable_deflate = enable_deflate
        self._min_compress_bytes = min_compress_bytes
        self._enc_pool = ArcPointer(_DeflateEncoderPool())
        self._tracker = _CompStreamTracker()

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._enable_gzip = copy._enable_gzip
        self._enable_deflate = copy._enable_deflate
        self._min_compress_bytes = copy._min_compress_bytes
        self._enc_pool = copy._enc_pool
        self._tracker = copy._tracker.copy()

    def _compress_stream_body[
        I: Io
    ](mut self, mut io: I, mut resp: Response, chosen: UInt8, tok: StopToken):
        if case .some(cl_sp) = resp.headers.get_span(HeaderId.CONTENT_LENGTH):
            if case .some(cl) = parse_decimal_int(cl_sp):
                if cl < self._min_compress_bytes:
                    return

        _append_vary_accept_encoding(resp.headers)
        if chosen == _ENC_NONE:
            return

        var in_stream_opt = resp.body.take_stream()
        if not in_stream_opt:
            return
        var in_stream = in_stream_opt.unsafe_take()

        var enc_val = Bytes.from_static(
            "gzip"
        ) if chosen == _ENC_GZIP else Bytes.from_static("deflate")
        if not io.supports_concurrency():
            _ = resp.headers.remove(HeaderId.CONTENT_LENGTH)
            resp.headers.append_validated(
                HeaderId.CONTENT_ENCODING, Bytes(), enc_val^
            )
            _weaken_etag(resp.headers)
            resp.body = _compress_stream_eager(
                io, in_stream^, chosen, self._enc_pool, tok
            )
            return

        if tok.stop_requested():
            in_stream.abort()
            return
        var shutdown_tok = self._tracker.stop_token()
        # Never bind request-scoped `tok` (e.g. stack-pinned TimeoutStopGuard)
        # into `BodyChannel` since `out_body` outlives `Service.call()`.
        var tx, out_body = BodyChannel.open(io, capacity=8)

        var box_alloc = alloc(Layout[_CompStreamTaskBox].single())
        var box_ptr = box_alloc^.unsafe_leak()
        var s_holder = MaybeUninit[BodySender](tx^)
        var i_holder = MaybeUninit[BodyStream](in_stream^)
        var sp = s_holder.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
        var ip = i_holder.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
        var pool_copy = self._enc_pool
        var tr_copy = self._tracker.copy()

        def _mk_box() {
            imm sp,
            imm ip,
            shutdown_tok,
            chosen,
            pool_copy,
            tr_copy,
        } -> _CompStreamTaskBox:
            return _CompStreamTaskBox(
                sp.unsafe_take_pointee(),
                ip.unsafe_take_pointee(),
                shutdown_tok,
                chosen,
                pool_copy,
                tr_copy.copy(),
            )

        box_ptr.unsafe_write(init_with=_mk_box)
        forget_deinit(s_holder^)
        forget_deinit(i_holder^)

        box_ptr[].done_node.reset(resume_fn=_on_comp_done_node)
        var dn_ptr = Pointer(to=box_ptr[].done_node).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        self._tracker.begin_producer()

        var wio = WebIo.from_io(io)
        try:
            wio.spawn_task(
                _compress_stream_producer,
                box_ptr.unsafe_bitcast[NoneType](),
                dn_ptr,
            )
        except:
            self._tracker.end_producer()
            if box_ptr[].has_payload:
                var s_drop = box_ptr[].sender.unsafe_ptr().unsafe_take_pointee()
                var i_drop = (
                    box_ptr[].in_stream.unsafe_ptr().unsafe_take_pointee()
                )
                box_ptr[].has_payload = False
                s_drop.close()
                resp.body = Body.stream(i_drop^)
            box_ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[_CompStreamTaskBox](
                    unsafe_owned_ptr=box_ptr,
                    layout=Layout[_CompStreamTaskBox].single(),
                )
            )
            out_body^.abort()
            return

        _ = resp.headers.remove(HeaderId.CONTENT_LENGTH)
        resp.headers.append_validated(
            HeaderId.CONTENT_ENCODING, Bytes(), enc_val^
        )
        _weaken_etag(resp.headers)
        resp.body = out_body^

    def _maybe_compress[
        I: Io
    ](mut self, mut io: I, mut resp: Response, chosen: UInt8, tok: StopToken):
        if not self._enable_gzip and not self._enable_deflate:
            return
        if resp.status.must_omit_body():
            return
        if resp.headers.contains(HeaderId.CONTENT_ENCODING):
            return
        if not _is_compressible_content_type(resp.headers):
            return
        if resp.body.is_stream():
            self._compress_stream_body(io, resp, chosen, tok)
            return
        if resp.body.is_empty():
            # Preserve RFC 9110 §12.5.5 Vary parity on HEAD responses whose
            # Content-Length indicates a compressible representation.
            if case .some(cl_sp) = resp.headers.get_span(
                HeaderId.CONTENT_LENGTH
            ):
                if case .some(cl) = parse_decimal_int(cl_sp):
                    if cl >= self._min_compress_bytes:
                        _append_vary_accept_encoding(resp.headers)
            return
        var raw_opt = resp.body.as_bytes()
        if not raw_opt:
            return
        var raw = raw_opt.unsafe_take()
        if len(raw) < self._min_compress_bytes:
            return

        # RFC 9110 §12.5.5: ALWAYS emit Vary: Accept-Encoding on compressible
        # responses even when serving uncompressed (chosen == _ENC_NONE).
        _append_vary_accept_encoding(resp.headers)
        if chosen == _ENC_NONE:
            return

        var st_ptr = self._enc_pool[].acquire()
        var compressed: Bytes
        if chosen == _ENC_GZIP:
            compressed = GzipEncoder.encode_with_state(raw.as_span(), st_ptr[])
            resp.headers.append_validated(
                HeaderId.CONTENT_ENCODING,
                Bytes(),
                Bytes.from_static("gzip"),
            )
        else:
            compressed = ZlibEncoder.encode_with_state(raw.as_span(), st_ptr[])
            resp.headers.append_validated(
                HeaderId.CONTENT_ENCODING,
                Bytes(),
                Bytes.from_static("deflate"),
            )
        self._enc_pool[].release(st_ptr)

        _ = resp.headers.remove(HeaderId.CONTENT_LENGTH)
        resp.headers.append_validated(
            HeaderId.CONTENT_LENGTH,
            Bytes(),
            _write_uint_bytes(len(compressed)),
        )
        _weaken_etag(resp.headers)
        resp.body = Body.full(compressed^)

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        var chosen = _negotiate_encoding(
            req.headers, self._enable_gzip, self._enable_deflate
        )
        var resp = _call_inner_comp(self._inner, io, req^, tok)
        self._maybe_compress(io, resp, chosen, tok)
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
        var chosen = _negotiate_encoding(
            req.headers, self._enable_gzip, self._enable_deflate
        )
        var resp: Response
        comptime if conforms_to(Self.S, BodyLimitAware):
            resp = (
                Pointer(to=self._inner)
                .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                .call_with_body_limit(io, req^, tok, body_limit)
            )
        else:
            resp = _call_inner_comp(self._inner, io, req^, tok)
        self._maybe_compress(io, resp, chosen, tok)
        return resp^

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        self._tracker.request_shutdown(io.worker())
        self._inner.on_shard_shutdown(io)
        self._tracker.wait_all(io)


struct CompressionLayer(Copyable, Deinitable, Layer, Movable, Send, Sync):
    """Response compression `Layer` supporting `gzip` and `deflate` (`zlib`) with streaming `Body.Stream`, `Vary`, & `ETag` weakening.
    """

    comptime Wrapped[S: Service] = CompressionService[S]

    var enable_gzip: Bool
    var enable_deflate: Bool
    var min_compress_bytes: Int

    def __init__(
        out self,
        *,
        enable_gzip: Bool = True,
        enable_deflate: Bool = True,
        min_compress_bytes: Int = 256,
    ):
        self.enable_gzip = enable_gzip
        self.enable_deflate = enable_deflate
        self.min_compress_bytes = (
            min_compress_bytes if min_compress_bytes >= 0 else 0
        )

    def layer[S: Service](deinit self, var inner: S) -> CompressionService[S]:
        return CompressionService[S](
            inner^,
            self.enable_gzip,
            self.enable_deflate,
            self.min_compress_bytes,
        )


# ===-----------------------------------------------------------------------===#
# DecompressionLayer (Bounded Anti-Bomb Request Decompression)
# ===-----------------------------------------------------------------------===#


def _parse_content_encodings(
    headers: HeaderMap, max_layers: Int
) raises Rejection -> List[UInt8]:
    var tokens = parse_content_encoding_tokens(headers)
    var layers = List[UInt8]()
    for i in range(len(tokens)):
        var tok = tokens[i].as_span()
        if ascii_eq_ignore_case(tok, "gzip") or ascii_eq_ignore_case(
            tok, "x-gzip"
        ):
            layers.append(_ENC_GZIP)
        elif ascii_eq_ignore_case(tok, "deflate"):
            layers.append(_ENC_DEFLATE)
        elif ascii_eq_ignore_case(tok, "identity"):
            pass
        else:
            raise Rejection.unsupported_media_type(
                "unsupported content-encoding"
            )
    if len(layers) > max_layers:
        raise Rejection.unsupported_media_type(
            "too many content-encoding layers"
        )
    return layers^


struct DecompressionService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Send where conforms_to(S, Send),
    Service,
):
    """Middleware `Service` decompressing request bodies with strict bomb-protection limits.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _limits: DecompressionLimits

    def __init__(out self, var inner: Self.S, limits: DecompressionLimits):
        self._inner = inner^
        self._limits = limits

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._limits = copy._limits

    def _decompress_request[
        I: Io
    ](self, mut io: I, mut req: Request, body_limit: Int = -1) raises Rejection:
        var layers = _parse_content_encodings(
            req.headers, self._limits.max_encoding_layers
        )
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

        var wire_len = len(compressed)
        var cur = compressed^
        var idx = len(layers) - 1
        while idx >= 0:
            var enc = layers[idx]
            if enc == _ENC_GZIP:
                cur = GzipDecoder.decode(
                    cur.as_span(), eff_limits, compressed_basis=wire_len
                )
            elif enc == _ENC_DEFLATE:
                cur = ZlibDecoder.decode(
                    cur.as_span(), eff_limits, compressed_basis=wire_len
                )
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
    """Request decompression `Layer` with incremental decompression-bomb limits (`413` / `415` / `400`).
    """

    comptime Wrapped[S: Service] = DecompressionService[S]

    var limits: DecompressionLimits

    def __init__(out self, limits: DecompressionLimits):
        self.limits = limits

    def __init__(
        out self,
        *,
        max_compressed_bytes: Int = 16 * 1024 * 1024,
        max_decompressed_bytes: Int = 16 * 1024 * 1024,
        max_expansion_ratio: Int = 100,
        min_ratio_exempt_bytes: Int = 4096,
        max_encoding_layers: Int = 2,
    ):
        self.limits = DecompressionLimits(
            max_compressed_bytes=max_compressed_bytes,
            max_decompressed_bytes=max_decompressed_bytes,
            max_expansion_ratio=max_expansion_ratio,
            min_ratio_exempt_bytes=min_ratio_exempt_bytes,
            max_encoding_layers=max_encoding_layers,
        )

    def layer[S: Service](deinit self, var inner: S) -> DecompressionService[S]:
        return DecompressionService[S](inner^, self.limits)
