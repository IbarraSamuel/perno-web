"""Pure-Mojo constant-time cryptographic primitives for `perno_web.{auth, security, session}`.

Zero `libcrypto` FFI, `alloc_spy == 0` core primitives, 100% `SimProactor` DST
deterministic:
  - FIPS 180-4 `SHA-256` and `SHA-512`
  - RFC 2104 / RFC 4231 `HMAC-SHA256`
  - RFC 5869 `HKDF-SHA256`
  - RFC 8439 + draft-irtf-cfrg-xchacha `XChaCha20-Poly1305` (ARX-only, 192-bit nonces)
  - RFC 8032 `Ed25519` over `SHA-512` (constant-time scalar-mul signing barriers,
    strict canonical decoding rejecting small-order points, non-canonical
    encodings, and `S >= L`)
  - Strict unpadded RFC 4648 §5 `base64url`
"""

from std.builtin.globals import global_constant
from std.collections import Array, List, Span
from std.memory import Pointer
from std.sys import inlined_assembly

from perno.bytes import BytesMut
from perno.spi import Io, Send, Sync, constant_time_eq, secure_zero


# ===-----------------------------------------------------------------------===#
# Compiler-Barriered Constant-Time Helpers & SecretKey32
# ===-----------------------------------------------------------------------===#


@inline(.never)
def _ct_barrier_u64(x: UInt64) -> UInt64:
    """Opaque compiler barrier preventing LLVM from introducing secret-dependent branches.
    """
    var v = x
    var ptr = Pointer(to=v).unsafe_bitcast[NoneType]()
    inlined_assembly[
        "", NoneType, constraints="r,~{memory}", has_side_effect=True
    ](ptr)
    return v


@inline(.always)
def _ct_mask_u64(bit: UInt64) -> UInt64:
    """Converts `bit in {0, 1}` into `0` or `0xFFFFFFFFFFFFFFFF` behind a compiler barrier.
    """
    return _ct_barrier_u64(UInt64(0) - (bit & UInt64(1)))


@inline(.always)
def _ct_eq_mask_u64(a: UInt64, b: UInt64) -> UInt64:
    """Returns `0xFFFFFFFFFFFFFFFF` iff `a == b`, else `0`, branchlessly."""
    var d = _ct_barrier_u64(a ^ b)
    var nz = (d | (UInt64(0) - d)) >> UInt64(63)
    return _ct_barrier_u64(nz - UInt64(1))


@inline(.always)
def _ct_select_u64(mask: UInt64, if_true: UInt64, if_false: UInt64) -> UInt64:
    return (if_false & ~mask) | (if_true & mask)


@inline(.always)
def _rotr32(x: UInt32, n: UInt32) -> UInt32:
    return (x >> n) | (x << (UInt32(32) - n))


@inline(.always)
def _rotl32(x: UInt32, n: UInt32) -> UInt32:
    return (x << n) | (x >> (UInt32(32) - n))


@inline(.always)
def _rotr64(x: UInt64, n: UInt64) -> UInt64:
    return (x >> n) | (x << (UInt64(64) - n))


@inline(.always)
def _load_u32_be(src: Span[UInt8, _], off: Int) -> UInt32:
    return (
        (UInt32(src[off]) << UInt32(24))
        | (UInt32(src[off + 1]) << UInt32(16))
        | (UInt32(src[off + 2]) << UInt32(8))
        | UInt32(src[off + 3])
    )


@inline(.always)
def _load_u32_le(src: Span[UInt8, _], off: Int) -> UInt32:
    return (
        UInt32(src[off])
        | (UInt32(src[off + 1]) << UInt32(8))
        | (UInt32(src[off + 2]) << UInt32(16))
        | (UInt32(src[off + 3]) << UInt32(24))
    )


@inline(.always)
def _store_u32_be(mut dst: Span[mut=True, UInt8, _], off: Int, v: UInt32):
    dst[off] = UInt8((v >> UInt32(24)) & UInt32(0xFF))
    dst[off + 1] = UInt8((v >> UInt32(16)) & UInt32(0xFF))
    dst[off + 2] = UInt8((v >> UInt32(8)) & UInt32(0xFF))
    dst[off + 3] = UInt8(v & UInt32(0xFF))


@inline(.always)
def _store_u32_le(mut dst: Span[mut=True, UInt8, _], off: Int, v: UInt32):
    dst[off] = UInt8(v & UInt32(0xFF))
    dst[off + 1] = UInt8((v >> UInt32(8)) & UInt32(0xFF))
    dst[off + 2] = UInt8((v >> UInt32(16)) & UInt32(0xFF))
    dst[off + 3] = UInt8((v >> UInt32(24)) & UInt32(0xFF))


@inline(.always)
def _load_u64_be(src: Span[UInt8, _], off: Int) -> UInt64:
    return (
        (UInt64(src[off]) << UInt64(56))
        | (UInt64(src[off + 1]) << UInt64(48))
        | (UInt64(src[off + 2]) << UInt64(40))
        | (UInt64(src[off + 3]) << UInt64(32))
        | (UInt64(src[off + 4]) << UInt64(24))
        | (UInt64(src[off + 5]) << UInt64(16))
        | (UInt64(src[off + 6]) << UInt64(8))
        | UInt64(src[off + 7])
    )


@inline(.always)
def _load_u64_le(src: Span[UInt8, _], off: Int) -> UInt64:
    return (
        UInt64(src[off])
        | (UInt64(src[off + 1]) << UInt64(8))
        | (UInt64(src[off + 2]) << UInt64(16))
        | (UInt64(src[off + 3]) << UInt64(24))
        | (UInt64(src[off + 4]) << UInt64(32))
        | (UInt64(src[off + 5]) << UInt64(40))
        | (UInt64(src[off + 6]) << UInt64(48))
        | (UInt64(src[off + 7]) << UInt64(56))
    )


@inline(.always)
def _store_u64_be(mut dst: Span[mut=True, UInt8, _], off: Int, v: UInt64):
    dst[off] = UInt8((v >> UInt64(56)) & UInt64(0xFF))
    dst[off + 1] = UInt8((v >> UInt64(48)) & UInt64(0xFF))
    dst[off + 2] = UInt8((v >> UInt64(40)) & UInt64(0xFF))
    dst[off + 3] = UInt8((v >> UInt64(32)) & UInt64(0xFF))
    dst[off + 4] = UInt8((v >> UInt64(24)) & UInt64(0xFF))
    dst[off + 5] = UInt8((v >> UInt64(16)) & UInt64(0xFF))
    dst[off + 6] = UInt8((v >> UInt64(8)) & UInt64(0xFF))
    dst[off + 7] = UInt8(v & UInt64(0xFF))


@inline(.always)
def _store_u64_le(mut dst: Span[mut=True, UInt8, _], off: Int, v: UInt64):
    dst[off] = UInt8(v & UInt64(0xFF))
    dst[off + 1] = UInt8((v >> UInt64(8)) & UInt64(0xFF))
    dst[off + 2] = UInt8((v >> UInt64(16)) & UInt64(0xFF))
    dst[off + 3] = UInt8((v >> UInt64(24)) & UInt64(0xFF))
    dst[off + 4] = UInt8((v >> UInt64(32)) & UInt64(0xFF))
    dst[off + 5] = UInt8((v >> UInt64(40)) & UInt64(0xFF))
    dst[off + 6] = UInt8((v >> UInt64(48)) & UInt64(0xFF))
    dst[off + 7] = UInt8((v >> UInt64(56)) & UInt64(0xFF))


struct SecretKey32(Copyable, Deinitable, Movable, Send, Sync):
    """32-byte secret key material wiped with `perno.spi.secure_zero` on `__deinit__`.
    """

    var bytes: Array[UInt8, 32]

    @inline(.always)
    def __init__(out self):
        self.bytes = Array[UInt8, 32](fill=UInt8(0))

    @inline(.always)
    def __init__(out self, raw: Array[UInt8, 32]):
        self.bytes = raw.copy()

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self.bytes = copy.bytes.copy()

    @inline(.always)
    def __init__(out self, *, deinit move: Self):
        self.bytes = move.bytes.copy()
        secure_zero(Span(move.bytes))

    def __deinit__(deinit self):
        secure_zero(Span(self.bytes))

    @staticmethod
    def from_span(data: Span[UInt8, _]) raises Error -> Self:
        if len(data) != 32:
            raise Error("SecretKey32 requires exactly 32 bytes")
        var arr = Array[UInt8, 32](fill=UInt8(0))
        for i in range(32):
            arr[i] = data[i]
        return Self(arr)

    @staticmethod
    def random[I: Io](mut io: I) raises -> Self:
        var arr = Array[UInt8, 32](fill=UInt8(0))
        io.io_fill_random(Span(arr))
        return Self(arr)

    @inline(.always)
    def as_span(ref self) -> Span[UInt8, origin_of(self.bytes)]:
        return Span(self.bytes)


# ===-----------------------------------------------------------------------===#
# FIPS 180-4 SHA-256
# ===-----------------------------------------------------------------------===#


comptime _SHA256_K: Array[UInt32, 64] = [
    UInt32(0x428A2F98),
    UInt32(0x71374491),
    UInt32(0xB5C0FBCF),
    UInt32(0xE9B5DBA5),
    UInt32(0x3956C25B),
    UInt32(0x59F111F1),
    UInt32(0x923F82A4),
    UInt32(0xAB1C5ED5),
    UInt32(0xD807AA98),
    UInt32(0x12835B01),
    UInt32(0x243185BE),
    UInt32(0x550C7DC3),
    UInt32(0x72BE5D74),
    UInt32(0x80DEB1FE),
    UInt32(0x9BDC06A7),
    UInt32(0xC19BF174),
    UInt32(0xE49B69C1),
    UInt32(0xEFBE4786),
    UInt32(0x0FC19DC6),
    UInt32(0x240CA1CC),
    UInt32(0x2DE92C6F),
    UInt32(0x4A7484AA),
    UInt32(0x5CB0A9DC),
    UInt32(0x76F988DA),
    UInt32(0x983E5152),
    UInt32(0xA831C66D),
    UInt32(0xB00327C8),
    UInt32(0xBF597FC7),
    UInt32(0xC6E00BF3),
    UInt32(0xD5A79147),
    UInt32(0x06CA6351),
    UInt32(0x14292967),
    UInt32(0x27B70A85),
    UInt32(0x2E1B2138),
    UInt32(0x4D2C6DFC),
    UInt32(0x53380D13),
    UInt32(0x650A7354),
    UInt32(0x766A0ABB),
    UInt32(0x81C2C92E),
    UInt32(0x92722C85),
    UInt32(0xA2BFE8A1),
    UInt32(0xA81A664B),
    UInt32(0xC24B8B70),
    UInt32(0xC76C51A3),
    UInt32(0xD192E819),
    UInt32(0xD6990624),
    UInt32(0xF40E3585),
    UInt32(0x106AA070),
    UInt32(0x19A4C116),
    UInt32(0x1E376C08),
    UInt32(0x2748774C),
    UInt32(0x34B0BCB5),
    UInt32(0x391C0CB3),
    UInt32(0x4ED8AA4A),
    UInt32(0x5B9CCA4F),
    UInt32(0x682E6FF3),
    UInt32(0x748F82EE),
    UInt32(0x78A5636F),
    UInt32(0x84C87814),
    UInt32(0x8CC70208),
    UInt32(0x90BEFFFA),
    UInt32(0xA4506CEB),
    UInt32(0xBEF9A3F7),
    UInt32(0xC67178F2),
]


struct Sha256(Copyable, Defaultable, Deinitable, Movable, Send):
    """Streaming FIPS 180-4 SHA-256 hasher (`alloc_spy == 0`)."""

    var _h: Array[UInt32, 8]
    var _buf: Array[UInt8, 64]
    var _buf_len: Int
    var _total_bytes: UInt64

    def __init__(out self):
        self._h = [
            UInt32(0x6A09E667),
            UInt32(0xBB67AE85),
            UInt32(0x3C6EF372),
            UInt32(0xA54FF53A),
            UInt32(0x510E527F),
            UInt32(0x9B05688C),
            UInt32(0x1F83D9AB),
            UInt32(0x5BE0CD19),
        ]
        self._buf = Array[UInt8, 64](fill=UInt8(0))
        self._buf_len = 0
        self._total_bytes = 0

    def __deinit__(deinit self):
        secure_zero(Span(self._buf))

    def _compress_block(mut self, block: Span[UInt8, _]):
        ref k = global_constant[_SHA256_K]()
        var w = Array[UInt32, 64](fill=UInt32(0))
        for i in range(16):
            w[i] = _load_u32_be(block, i * 4)
        for i in range(16, 64):
            var s0 = (
                _rotr32(w[i - 15], 7)
                ^ _rotr32(w[i - 15], 18)
                ^ (w[i - 15] >> UInt32(3))
            )
            var s1 = (
                _rotr32(w[i - 2], 17)
                ^ _rotr32(w[i - 2], 19)
                ^ (w[i - 2] >> UInt32(10))
            )
            w[i] = w[i - 16] + s0 + w[i - 7] + s1

        var a = self._h[0]
        var b = self._h[1]
        var c = self._h[2]
        var d = self._h[3]
        var e = self._h[4]
        var f = self._h[5]
        var g = self._h[6]
        var h = self._h[7]

        for i in range(64):
            var S1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
            var ch = (e & f) ^ ((~e) & g)
            var temp1 = h + S1 + ch + k[i] + w[i]
            var S0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
            var maj = (a & b) ^ (a & c) ^ (b & c)
            var temp2 = S0 + maj
            h = g
            g = f
            f = e
            e = d + temp1
            d = c
            c = b
            b = a
            a = temp1 + temp2

        self._h[0] += a
        self._h[1] += b
        self._h[2] += c
        self._h[3] += d
        self._h[4] += e
        self._h[5] += f
        self._h[6] += g
        self._h[7] += h

    def update(mut self, data: Span[UInt8, _]):
        var n = len(data)
        if n == 0:
            return
        self._total_bytes += UInt64(n)
        var pos = 0
        if self._buf_len > 0:
            var take = 64 - self._buf_len
            if n < take:
                take = n
            for i in range(take):
                self._buf[self._buf_len + i] = data[i]
            self._buf_len += take
            pos += take
            if self._buf_len == 64:
                var bcopy = self._buf.copy()
                self._compress_block(Span(bcopy))
                self._buf_len = 0
        while pos + 64 <= n:
            self._compress_block(data.unsafe_subspan(offset=pos, length=64))
            pos += 64
        while pos < n:
            self._buf[self._buf_len] = data[pos]
            self._buf_len += 1
            pos += 1

    def finalize(deinit self) -> Array[UInt8, 32]:
        var s = self^
        var total_bits = s._total_bytes * UInt64(8)
        s._buf[s._buf_len] = UInt8(0x80)
        s._buf_len += 1
        if s._buf_len > 56:
            while s._buf_len < 64:
                s._buf[s._buf_len] = UInt8(0)
                s._buf_len += 1
            var bcopy = s._buf.copy()
            s._compress_block(Span(bcopy))
            s._buf_len = 0
        while s._buf_len < 56:
            s._buf[s._buf_len] = UInt8(0)
            s._buf_len += 1
        var bsp = Span(s._buf)
        _store_u64_be(bsp, 56, total_bits)
        var bcopy2 = s._buf.copy()
        s._compress_block(Span(bcopy2))

        var out = Array[UInt8, 32](fill=UInt8(0))
        var osp = Span(out)
        for i in range(8):
            _store_u32_be(osp, i * 4, s._h[i])
        return out^


def sha256(data: Span[UInt8, _]) -> Array[UInt8, 32]:
    """One-shot FIPS 180-4 SHA-256 digest (`alloc_spy == 0`)."""
    var h = Sha256()
    h.update(data)
    return h^.finalize()


# ===-----------------------------------------------------------------------===#
# FIPS 180-4 SHA-512 (Required by RFC 8032 Ed25519)
# ===-----------------------------------------------------------------------===#


comptime _SHA512_K: Array[UInt64, 80] = [
    UInt64(0x428A2F98D728AE22),
    UInt64(0x7137449123EF65CD),
    UInt64(0xB5C0FBCFEC4D3B2F),
    UInt64(0xE9B5DBA58189DBBC),
    UInt64(0x3956C25BF348B538),
    UInt64(0x59F111F1B605D019),
    UInt64(0x923F82A4AF194F9B),
    UInt64(0xAB1C5ED5DA6D8118),
    UInt64(0xD807AA98A3030242),
    UInt64(0x12835B0145706FBE),
    UInt64(0x243185BE4EE4B28C),
    UInt64(0x550C7DC3D5FFB4E2),
    UInt64(0x72BE5D74F27B896F),
    UInt64(0x80DEB1FE3B1696B1),
    UInt64(0x9BDC06A725C71235),
    UInt64(0xC19BF174CF692694),
    UInt64(0xE49B69C19EF14AD2),
    UInt64(0xEFBE4786384F25E3),
    UInt64(0x0FC19DC68B8CD5B5),
    UInt64(0x240CA1CC77AC9C65),
    UInt64(0x2DE92C6F592B0275),
    UInt64(0x4A7484AA6EA6E483),
    UInt64(0x5CB0A9DCBD41FBD4),
    UInt64(0x76F988DA831153B5),
    UInt64(0x983E5152EE66DFAB),
    UInt64(0xA831C66D2DB43210),
    UInt64(0xB00327C898FB213F),
    UInt64(0xBF597FC7BEEF0EE4),
    UInt64(0xC6E00BF33DA88FC2),
    UInt64(0xD5A79147930AA725),
    UInt64(0x06CA6351E003826F),
    UInt64(0x142929670A0E6E70),
    UInt64(0x27B70A8546D22FFC),
    UInt64(0x2E1B21385C26C926),
    UInt64(0x4D2C6DFC5AC42AED),
    UInt64(0x53380D139D95B3DF),
    UInt64(0x650A73548BAF63DE),
    UInt64(0x766A0ABB3C77B2A8),
    UInt64(0x81C2C92E47EDAEE6),
    UInt64(0x92722C851482353B),
    UInt64(0xA2BFE8A14CF10364),
    UInt64(0xA81A664BBC423001),
    UInt64(0xC24B8B70D0F89791),
    UInt64(0xC76C51A30654BE30),
    UInt64(0xD192E819D6EF5218),
    UInt64(0xD69906245565A910),
    UInt64(0xF40E35855771202A),
    UInt64(0x106AA07032BBD1B8),
    UInt64(0x19A4C116B8D2D0C8),
    UInt64(0x1E376C085141AB53),
    UInt64(0x2748774CDF8EEB99),
    UInt64(0x34B0BCB5E19B48A8),
    UInt64(0x391C0CB3C5C95A63),
    UInt64(0x4ED8AA4AE3418ACB),
    UInt64(0x5B9CCA4F7763E373),
    UInt64(0x682E6FF3D6B2B8A3),
    UInt64(0x748F82EE5DEFB2FC),
    UInt64(0x78A5636F43172F60),
    UInt64(0x84C87814A1F0AB72),
    UInt64(0x8CC702081A6439EC),
    UInt64(0x90BEFFFA23631E28),
    UInt64(0xA4506CEBDE82BDE9),
    UInt64(0xBEF9A3F7B2C67915),
    UInt64(0xC67178F2E372532B),
    UInt64(0xCA273ECEEA26619C),
    UInt64(0xD186B8C721C0C207),
    UInt64(0xEADA7DD6CDE0EB1E),
    UInt64(0xF57D4F7FEE6ED178),
    UInt64(0x06F067AA72176FBA),
    UInt64(0x0A637DC5A2C898A6),
    UInt64(0x113F9804BEF90DAE),
    UInt64(0x1B710B35131C471B),
    UInt64(0x28DB77F523047D84),
    UInt64(0x32CAAB7B40C72493),
    UInt64(0x3C9EBE0A15C9BEBC),
    UInt64(0x431D67C49C100D4C),
    UInt64(0x4CC5D4BECB3E42B6),
    UInt64(0x597F299CFC657E2A),
    UInt64(0x5FCB6FAB3AD6FAEC),
    UInt64(0x6C44198C4A475817),
]


struct Sha512(Copyable, Defaultable, Deinitable, Movable, Send):
    """Streaming FIPS 180-4 SHA-512 hasher (`alloc_spy == 0`)."""

    var _h: Array[UInt64, 8]
    var _buf: Array[UInt8, 128]
    var _buf_len: Int
    var _total_lo: UInt64
    var _total_hi: UInt64

    def __init__(out self):
        self._h = [
            UInt64(0x6A09E667F3BCC908),
            UInt64(0xBB67AE8584CAA73B),
            UInt64(0x3C6EF372FE94F82B),
            UInt64(0xA54FF53A5F1D36F1),
            UInt64(0x510E527FADE682D1),
            UInt64(0x9B05688C2B3E6C1F),
            UInt64(0x1F83D9ABFB41BD6B),
            UInt64(0x5BE0CD19137E2179),
        ]
        self._buf = Array[UInt8, 128](fill=UInt8(0))
        self._buf_len = 0
        self._total_lo = 0
        self._total_hi = 0

    def __deinit__(deinit self):
        secure_zero(Span(self._buf))

    def _compress_block(mut self, block: Span[UInt8, _]):
        ref k = global_constant[_SHA512_K]()
        var w = Array[UInt64, 80](fill=UInt64(0))
        for i in range(16):
            w[i] = _load_u64_be(block, i * 8)
        for i in range(16, 80):
            var s0 = (
                _rotr64(w[i - 15], 1)
                ^ _rotr64(w[i - 15], 8)
                ^ (w[i - 15] >> UInt64(7))
            )
            var s1 = (
                _rotr64(w[i - 2], 19)
                ^ _rotr64(w[i - 2], 61)
                ^ (w[i - 2] >> UInt64(6))
            )
            w[i] = w[i - 16] + s0 + w[i - 7] + s1

        var a = self._h[0]
        var b = self._h[1]
        var c = self._h[2]
        var d = self._h[3]
        var e = self._h[4]
        var f = self._h[5]
        var g = self._h[6]
        var h = self._h[7]

        for i in range(80):
            var S1 = _rotr64(e, 14) ^ _rotr64(e, 18) ^ _rotr64(e, 41)
            var ch = (e & f) ^ ((~e) & g)
            var temp1 = h + S1 + ch + k[i] + w[i]
            var S0 = _rotr64(a, 28) ^ _rotr64(a, 34) ^ _rotr64(a, 39)
            var maj = (a & b) ^ (a & c) ^ (b & c)
            var temp2 = S0 + maj
            h = g
            g = f
            f = e
            e = d + temp1
            d = c
            c = b
            b = a
            a = temp1 + temp2

        self._h[0] += a
        self._h[1] += b
        self._h[2] += c
        self._h[3] += d
        self._h[4] += e
        self._h[5] += f
        self._h[6] += g
        self._h[7] += h

    def update(mut self, data: Span[UInt8, _]):
        var n = len(data)
        if n == 0:
            return
        var add = UInt64(n)
        var prev_lo = self._total_lo
        self._total_lo += add
        if self._total_lo < prev_lo:
            self._total_hi += 1
        var pos = 0
        if self._buf_len > 0:
            var take = 128 - self._buf_len
            if n < take:
                take = n
            for i in range(take):
                self._buf[self._buf_len + i] = data[i]
            self._buf_len += take
            pos += take
            if self._buf_len == 128:
                var bcopy = self._buf.copy()
                self._compress_block(Span(bcopy))
                self._buf_len = 0
        while pos + 128 <= n:
            self._compress_block(data.unsafe_subspan(offset=pos, length=128))
            pos += 128
        while pos < n:
            self._buf[self._buf_len] = data[pos]
            self._buf_len += 1
            pos += 1

    def finalize(deinit self) -> Array[UInt8, 64]:
        var s = self^
        var bits_hi = (s._total_hi << UInt64(3)) | (s._total_lo >> UInt64(61))
        var bits_lo = s._total_lo << UInt64(3)
        s._buf[s._buf_len] = UInt8(0x80)
        s._buf_len += 1
        if s._buf_len > 112:
            while s._buf_len < 128:
                s._buf[s._buf_len] = UInt8(0)
                s._buf_len += 1
            var bcopy = s._buf.copy()
            s._compress_block(Span(bcopy))
            s._buf_len = 0
        while s._buf_len < 112:
            s._buf[s._buf_len] = UInt8(0)
            s._buf_len += 1
        var bsp = Span(s._buf)
        _store_u64_be(bsp, 112, bits_hi)
        _store_u64_be(bsp, 120, bits_lo)
        var bcopy2 = s._buf.copy()
        s._compress_block(Span(bcopy2))

        var out = Array[UInt8, 64](fill=UInt8(0))
        var osp = Span(out)
        for i in range(8):
            _store_u64_be(osp, i * 8, s._h[i])
        return out^


def sha512(data: Span[UInt8, _]) -> Array[UInt8, 64]:
    """One-shot FIPS 180-4 SHA-512 digest (`alloc_spy == 0`)."""
    var h = Sha512()
    h.update(data)
    return h^.finalize()


# ===-----------------------------------------------------------------------===#
# RFC 2104 / RFC 4231 HMAC-SHA256 & RFC 5869 HKDF-SHA256
# ===-----------------------------------------------------------------------===#


def hmac_sha256(key: Span[UInt8, _], msg: Span[UInt8, _]) -> Array[UInt8, 32]:
    """Computes RFC 2104 HMAC-SHA256 (`alloc_spy == 0`, wipes key pads)."""
    var key_block = Array[UInt8, 64](fill=UInt8(0))
    if len(key) > 64:
        var kh = sha256(key)
        for i in range(32):
            key_block[i] = kh[i]
        secure_zero(Span(kh))
    else:
        for i in range(len(key)):
            key_block[i] = key[i]

    var ipad = Array[UInt8, 64](fill=UInt8(0))
    var opad = Array[UInt8, 64](fill=UInt8(0))
    for i in range(64):
        ipad[i] = key_block[i] ^ UInt8(0x36)
        opad[i] = key_block[i] ^ UInt8(0x5C)
    secure_zero(Span(key_block))

    var inner = Sha256()
    inner.update(Span(ipad))
    inner.update(msg)
    var inner_digest = inner^.finalize()
    secure_zero(Span(ipad))

    var outer = Sha256()
    outer.update(Span(opad))
    outer.update(Span(inner_digest))
    var out = outer^.finalize()
    secure_zero(Span(opad))
    secure_zero(Span(inner_digest))
    return out^


def hmac_sha256_verify(
    key: Span[UInt8, _], msg: Span[UInt8, _], expected_tag: Span[UInt8, _]
) -> Bool:
    """Constant-time HMAC-SHA256 verification via `perno.spi.constant_time_eq`.
    """
    if len(expected_tag) != 32:
        return False
    var mac = hmac_sha256(key, msg)
    var ok = constant_time_eq(Span(mac), expected_tag)
    secure_zero(Span(mac))
    return ok


def hkdf_extract_sha256(
    salt: Span[UInt8, _], ikm: Span[UInt8, _]
) -> Array[UInt8, 32]:
    """RFC 5869 HKDF-Extract with SHA-256."""
    if len(salt) == 0:
        var zero_salt = Array[UInt8, 32](fill=UInt8(0))
        return hmac_sha256(Span(zero_salt), ikm)
    return hmac_sha256(salt, ikm)


def hkdf_expand_sha256(
    prk: Span[UInt8, _],
    info: Span[UInt8, _],
    mut out: Span[mut=True, UInt8, _],
) raises Error:
    """RFC 5869 HKDF-Expand with SHA-256 (max output 255 * 32 = 8160 bytes)."""
    var n = len(out)
    if n > 255 * 32:
        raise Error("HKDF-SHA256 output length exceeds 8160 bytes")
    if n == 0:
        return
    var blocks = (n + 31) // 32
    var prev = Array[UInt8, 32](fill=UInt8(0))
    var has_prev = False
    var written = 0
    for counter in range(1, blocks + 1):
        var key_block = Array[UInt8, 64](fill=UInt8(0))
        if len(prk) > 64:
            var kh = sha256(prk)
            for j in range(32):
                key_block[j] = kh[j]
            secure_zero(Span(kh))
        else:
            for j in range(len(prk)):
                key_block[j] = prk[j]
        var ipad = Array[UInt8, 64](fill=UInt8(0))
        var opad = Array[UInt8, 64](fill=UInt8(0))
        for j in range(64):
            ipad[j] = key_block[j] ^ UInt8(0x36)
            opad[j] = key_block[j] ^ UInt8(0x5C)
        secure_zero(Span(key_block))

        var inner = Sha256()
        inner.update(Span(ipad))
        if has_prev:
            inner.update(Span(prev))
        if len(info) > 0:
            inner.update(info)
        var c_arr: Array[UInt8, 1] = [UInt8(counter)]
        inner.update(Span(c_arr))
        var inner_dig = inner^.finalize()
        secure_zero(Span(ipad))

        var outer = Sha256()
        outer.update(Span(opad))
        outer.update(Span(inner_dig))
        prev = outer^.finalize()
        secure_zero(Span(opad))
        secure_zero(Span(inner_dig))
        has_prev = True

        var take = 32 if written + 32 <= n else (n - written)
        for j in range(take):
            out[written + j] = prev[j]
        written += take
    secure_zero(Span(prev))


def hkdf_derive_key32(
    master: Span[UInt8, _],
    salt: Span[UInt8, _],
    info: Span[UInt8, _],
) -> Array[UInt8, 32]:
    """Derives a domain-separated 32-byte key via HKDF-SHA256 (`alloc_spy == 0`).
    """
    var prk = hkdf_extract_sha256(salt, master)
    var out = Array[UInt8, 32](fill=UInt8(0))
    var osp = Span(out)
    try:
        hkdf_expand_sha256(Span(prk), info, osp)
    except:
        pass
    secure_zero(Span(prk))
    return out^


# ===-----------------------------------------------------------------------===#
# RFC 8439 ChaCha20, HChaCha20, Poly1305 & XChaCha20-Poly1305
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _qr(mut s: Array[UInt32, 16], a: Int, b: Int, c: Int, d: Int):
    s[a] += s[b]
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] += s[d]
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] += s[b]
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] += s[d]
    s[b] = _rotl32(s[b] ^ s[c], 7)


def chacha20_block(
    key: Span[UInt8, _], counter: UInt32, nonce12: Span[UInt8, _]
) -> Array[UInt8, 64]:
    """Computes one 64-byte RFC 8439 ChaCha20 keystream block."""
    var init = Array[UInt32, 16](fill=UInt32(0))
    init[0] = UInt32(0x61707865)
    init[1] = UInt32(0x3320646E)
    init[2] = UInt32(0x79622D32)
    init[3] = UInt32(0x6B206574)
    for i in range(8):
        init[4 + i] = _load_u32_le(key, i * 4)
    init[12] = counter
    init[13] = _load_u32_le(nonce12, 0)
    init[14] = _load_u32_le(nonce12, 4)
    init[15] = _load_u32_le(nonce12, 8)

    var w = init.copy()
    for _ in range(10):
        _qr(w, 0, 4, 8, 12)
        _qr(w, 1, 5, 9, 13)
        _qr(w, 2, 6, 10, 14)
        _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15)
        _qr(w, 1, 6, 11, 12)
        _qr(w, 2, 7, 8, 13)
        _qr(w, 3, 4, 9, 14)

    var out = Array[UInt8, 64](fill=UInt8(0))
    var osp = Span(out)
    for i in range(16):
        _store_u32_le(osp, i * 4, w[i] + init[i])
    return out^


def hchacha20(key: Span[UInt8, _], nonce16: Span[UInt8, _]) -> Array[UInt8, 32]:
    """Computes draft-irtf-cfrg-xchacha HChaCha20 subkey derivation."""
    var w = Array[UInt32, 16](fill=UInt32(0))
    w[0] = UInt32(0x61707865)
    w[1] = UInt32(0x3320646E)
    w[2] = UInt32(0x79622D32)
    w[3] = UInt32(0x6B206574)
    for i in range(8):
        w[4 + i] = _load_u32_le(key, i * 4)
    for i in range(4):
        w[12 + i] = _load_u32_le(nonce16, i * 4)

    for _ in range(10):
        _qr(w, 0, 4, 8, 12)
        _qr(w, 1, 5, 9, 13)
        _qr(w, 2, 6, 10, 14)
        _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15)
        _qr(w, 1, 6, 11, 12)
        _qr(w, 2, 7, 8, 13)
        _qr(w, 3, 4, 9, 14)

    var out = Array[UInt8, 32](fill=UInt8(0))
    var osp = Span(out)
    for i in range(4):
        _store_u32_le(osp, i * 4, w[i])
        _store_u32_le(osp, 16 + i * 4, w[12 + i])
    return out^


def _chacha20_xor(
    key: Span[UInt8, _],
    nonce12: Span[UInt8, _],
    initial_counter: UInt32,
    src: Span[UInt8, _],
    mut dst: Span[mut=True, UInt8, _],
):
    var n = len(src)
    var counter = initial_counter
    var pos = 0
    while pos < n:
        var ks = chacha20_block(key, counter, nonce12)
        var take = 64 if pos + 64 <= n else (n - pos)
        for i in range(take):
            dst[pos + i] = src[pos + i] ^ ks[i]
        secure_zero(Span(ks))
        pos += take
        counter += 1


struct _Poly1305(Deinitable, Movable):
    """Constant-time RFC 8439 Poly1305 authenticator (26-bit limb arithmetic).
    """

    var r0: UInt64
    var r1: UInt64
    var r2: UInt64
    var r3: UInt64
    var r4: UInt64
    var s1: UInt64
    var s2: UInt64
    var s3: UInt64
    var s4: UInt64
    var h0: UInt64
    var h1: UInt64
    var h2: UInt64
    var h3: UInt64
    var h4: UInt64
    var pad0: UInt64
    var pad1: UInt64
    var pad2: UInt64
    var pad3: UInt64
    var buf: Array[UInt8, 16]
    var buf_len: Int

    def __init__(out self, otk32: Span[UInt8, _]):
        var t0 = _load_u32_le(otk32, 0)
        var t1 = _load_u32_le(otk32, 4)
        var t2 = _load_u32_le(otk32, 8)
        var t3 = _load_u32_le(otk32, 12)
        self.r0 = UInt64(t0 & UInt32(0x03FFFFFF))
        self.r1 = UInt64(((t0 >> 26) | (t1 << 6)) & UInt32(0x03FFFF03))
        self.r2 = UInt64(((t1 >> 20) | (t2 << 12)) & UInt32(0x03FFC0FF))
        self.r3 = UInt64(((t2 >> 14) | (t3 << 18)) & UInt32(0x03F03FFF))
        self.r4 = UInt64((t3 >> 8) & UInt32(0x000FFFFF))
        self.s1 = self.r1 * 5
        self.s2 = self.r2 * 5
        self.s3 = self.r3 * 5
        self.s4 = self.r4 * 5
        self.h0 = 0
        self.h1 = 0
        self.h2 = 0
        self.h3 = 0
        self.h4 = 0
        self.pad0 = UInt64(_load_u32_le(otk32, 16))
        self.pad1 = UInt64(_load_u32_le(otk32, 20))
        self.pad2 = UInt64(_load_u32_le(otk32, 24))
        self.pad3 = UInt64(_load_u32_le(otk32, 28))
        self.buf = Array[UInt8, 16](fill=UInt8(0))
        self.buf_len = 0

    def __deinit__(deinit self):
        secure_zero(Span(self.buf))

    def _block(mut self, block: Span[UInt8, _], is_final: Bool):
        var hibit: UInt64 = UInt64(0) if is_final else (UInt64(1) << UInt64(24))
        var t0 = UInt64(_load_u32_le(block, 0))
        var t1 = UInt64(_load_u32_le(block, 4))
        var t2 = UInt64(_load_u32_le(block, 8))
        var t3 = UInt64(_load_u32_le(block, 12))

        self.h0 += t0 & UInt64(0x3FFFFFF)
        self.h1 += ((t0 >> 26) | (t1 << 6)) & UInt64(0x3FFFFFF)
        self.h2 += ((t1 >> 20) | (t2 << 12)) & UInt64(0x3FFFFFF)
        self.h3 += ((t2 >> 14) | (t3 << 18)) & UInt64(0x3FFFFFF)
        self.h4 += (t3 >> 8) | hibit

        var d0 = (
            self.h0 * self.r0
            + self.h1 * self.s4
            + self.h2 * self.s3
            + self.h3 * self.s2
            + self.h4 * self.s1
        )
        var d1 = (
            self.h0 * self.r1
            + self.h1 * self.r0
            + self.h2 * self.s4
            + self.h3 * self.s3
            + self.h4 * self.s2
        )
        var d2 = (
            self.h0 * self.r2
            + self.h1 * self.r1
            + self.h2 * self.r0
            + self.h3 * self.s4
            + self.h4 * self.s3
        )
        var d3 = (
            self.h0 * self.r3
            + self.h1 * self.r2
            + self.h2 * self.r1
            + self.h3 * self.r0
            + self.h4 * self.s4
        )
        var d4 = (
            self.h0 * self.r4
            + self.h1 * self.r3
            + self.h2 * self.r2
            + self.h3 * self.r1
            + self.h4 * self.r0
        )

        var c = d0 >> 26
        self.h0 = d0 & UInt64(0x3FFFFFF)
        d1 += c
        c = d1 >> 26
        self.h1 = d1 & UInt64(0x3FFFFFF)
        d2 += c
        c = d2 >> 26
        self.h2 = d2 & UInt64(0x3FFFFFF)
        d3 += c
        c = d3 >> 26
        self.h3 = d3 & UInt64(0x3FFFFFF)
        d4 += c
        c = d4 >> 26
        self.h4 = d4 & UInt64(0x3FFFFFF)
        self.h0 += c * 5
        c = self.h0 >> 26
        self.h0 &= UInt64(0x3FFFFFF)
        self.h1 += c

    def update(mut self, data: Span[UInt8, _]):
        var n = len(data)
        var pos = 0
        if self.buf_len > 0:
            var take = 16 - self.buf_len
            if n < take:
                take = n
            for i in range(take):
                self.buf[self.buf_len + i] = data[i]
            self.buf_len += take
            pos += take
            if self.buf_len == 16:
                var bcopy = self.buf.copy()
                self._block(Span(bcopy), is_final=False)
                self.buf_len = 0
        while pos + 16 <= n:
            self._block(
                data.unsafe_subspan(offset=pos, length=16), is_final=False
            )
            pos += 16
        while pos < n:
            self.buf[self.buf_len] = data[pos]
            self.buf_len += 1
            pos += 1

    def pad16(mut self):
        if self.buf_len > 0:
            var zeros = Array[UInt8, 16](fill=UInt8(0))
            var rem = 16 - self.buf_len
            self.update(Span(zeros).unsafe_subspan(offset=0, length=rem))

    def finalize(deinit self) -> Array[UInt8, 16]:
        var s = self^
        if s.buf_len > 0:
            var block = Array[UInt8, 16](fill=UInt8(0))
            for i in range(s.buf_len):
                block[i] = s.buf[i]
            block[s.buf_len] = UInt8(1)
            s._block(Span(block), is_final=True)

        var c = s.h1 >> 26
        s.h1 &= UInt64(0x3FFFFFF)
        s.h2 += c
        c = s.h2 >> 26
        s.h2 &= UInt64(0x3FFFFFF)
        s.h3 += c
        c = s.h3 >> 26
        s.h3 &= UInt64(0x3FFFFFF)
        s.h4 += c
        c = s.h4 >> 26
        s.h4 &= UInt64(0x3FFFFFF)
        s.h0 += c * 5
        c = s.h0 >> 26
        s.h0 &= UInt64(0x3FFFFFF)
        s.h1 += c

        var g0 = s.h0 + 5
        c = g0 >> 26
        g0 &= UInt64(0x3FFFFFF)
        var g1 = s.h1 + c
        c = g1 >> 26
        g1 &= UInt64(0x3FFFFFF)
        var g2 = s.h2 + c
        c = g2 >> 26
        g2 &= UInt64(0x3FFFFFF)
        var g3 = s.h3 + c
        c = g3 >> 26
        g3 &= UInt64(0x3FFFFFF)
        var g4 = s.h4 + c - (UInt64(1) << UInt64(26))

        var mask = _ct_barrier_u64((g4 >> UInt64(63)) - UInt64(1))
        s.h0 = _ct_select_u64(mask, g0, s.h0)
        s.h1 = _ct_select_u64(mask, g1, s.h1)
        s.h2 = _ct_select_u64(mask, g2, s.h2)
        s.h3 = _ct_select_u64(mask, g3, s.h3)
        s.h4 = _ct_select_u64(mask, g4, s.h4)

        var f0 = ((s.h0) | (s.h1 << 26)) & UInt64(0xFFFFFFFF)
        var f1 = ((s.h1 >> 6) | (s.h2 << 20)) & UInt64(0xFFFFFFFF)
        var f2 = ((s.h2 >> 12) | (s.h3 << 14)) & UInt64(0xFFFFFFFF)
        var f3 = ((s.h3 >> 18) | (s.h4 << 8)) & UInt64(0xFFFFFFFF)

        f0 += s.pad0
        f1 += s.pad1 + (f0 >> 32)
        f2 += s.pad2 + (f1 >> 32)
        f3 += s.pad3 + (f2 >> 32)

        var tag = Array[UInt8, 16](fill=UInt8(0))
        var tsp = Span(tag)
        _store_u32_le(tsp, 0, UInt32(f0 & UInt64(0xFFFFFFFF)))
        _store_u32_le(tsp, 4, UInt32(f1 & UInt64(0xFFFFFFFF)))
        _store_u32_le(tsp, 8, UInt32(f2 & UInt64(0xFFFFFFFF)))
        _store_u32_le(tsp, 12, UInt32(f3 & UInt64(0xFFFFFFFF)))
        return tag^


def poly1305_mac(
    otk32: Span[UInt8, _], msg: Span[UInt8, _]
) -> Array[UInt8, 16]:
    """One-shot RFC 8439 Poly1305 MAC."""
    var p = _Poly1305(otk32)
    p.update(msg)
    return p^.finalize()


def _aead_poly1305_tag(
    otk32: Span[UInt8, _], aad: Span[UInt8, _], ct: Span[UInt8, _]
) -> Array[UInt8, 16]:
    var p = _Poly1305(otk32)
    if len(aad) > 0:
        p.update(aad)
        p.pad16()
    if len(ct) > 0:
        p.update(ct)
        p.pad16()
    var lens = Array[UInt8, 16](fill=UInt8(0))
    var lsp = Span(lens)
    _store_u64_le(lsp, 0, UInt64(len(aad)))
    _store_u64_le(lsp, 8, UInt64(len(ct)))
    p.update(Span(lens))
    return p^.finalize()


def chacha20_poly1305_seal(
    key32: Span[UInt8, _],
    nonce12: Span[UInt8, _],
    aad: Span[UInt8, _],
    plaintext: Span[UInt8, _],
    mut out_ct_tag: BytesMut,
):
    """RFC 8439 ChaCha20-Poly1305 AEAD seal (appends `ciphertext || 16-byte tag`).
    """
    var poly_block = chacha20_block(key32, UInt32(0), nonce12)
    var otk = Span(poly_block).unsafe_subspan(offset=0, length=32)

    var ct_start = len(out_ct_tag)
    var pt_len = len(plaintext)
    out_ct_tag.reserve(pt_len + 16)
    var ct_buf = List[UInt8](capacity=pt_len)
    ct_buf.resize(pt_len, UInt8(0))
    if pt_len > 0:
        var ct_sp = Span(ct_buf)
        _chacha20_xor(key32, nonce12, UInt32(1), plaintext, ct_sp)
        out_ct_tag.extend(Span(ct_buf))
    var tag = _aead_poly1305_tag(otk, aad, Span(ct_buf))
    out_ct_tag.extend(Span(tag))
    _ = ct_start
    secure_zero(Span(poly_block))


def chacha20_poly1305_open(
    key32: Span[UInt8, _],
    nonce12: Span[UInt8, _],
    aad: Span[UInt8, _],
    ct_and_tag: Span[UInt8, _],
    mut out_pt: BytesMut,
) -> Bool:
    """RFC 8439 ChaCha20-Poly1305 AEAD open (constant-time verify before decrypt).
    """
    if len(ct_and_tag) < 16:
        return False
    var ct_len = len(ct_and_tag) - 16
    var ct = ct_and_tag.unsafe_subspan(offset=0, length=ct_len)
    var given_tag = ct_and_tag.unsafe_subspan(offset=ct_len, length=16)

    var poly_block = chacha20_block(key32, UInt32(0), nonce12)
    var otk = Span(poly_block).unsafe_subspan(offset=0, length=32)
    var expected_tag = _aead_poly1305_tag(otk, aad, ct)
    var ok = constant_time_eq(Span(expected_tag), given_tag)
    secure_zero(Span(poly_block))
    secure_zero(Span(expected_tag))
    if not ok:
        return False

    if ct_len > 0:
        var pt_buf = List[UInt8](capacity=ct_len)
        pt_buf.resize(ct_len, UInt8(0))
        var pt_sp = Span(pt_buf)
        _chacha20_xor(key32, nonce12, UInt32(1), ct, pt_sp)
        out_pt.extend(Span(pt_buf))
        secure_zero(Span(pt_buf))
    return True


def xchacha20_poly1305_seal(
    key32: Span[UInt8, _],
    nonce24: Span[UInt8, _],
    aad: Span[UInt8, _],
    plaintext: Span[UInt8, _],
    mut out_ct_tag: BytesMut,
):
    """Draft-irtf-cfrg-xchacha XChaCha20-Poly1305 AEAD seal (192-bit nonce)."""
    var subkey = hchacha20(key32, nonce24.unsafe_subspan(offset=0, length=16))
    var nonce12 = Array[UInt8, 12](fill=UInt8(0))
    for i in range(8):
        nonce12[4 + i] = nonce24[16 + i]
    chacha20_poly1305_seal(
        Span(subkey), Span(nonce12), aad, plaintext, out_ct_tag
    )
    secure_zero(Span(subkey))


def xchacha20_poly1305_open(
    key32: Span[UInt8, _],
    nonce24: Span[UInt8, _],
    aad: Span[UInt8, _],
    ct_and_tag: Span[UInt8, _],
    mut out_pt: BytesMut,
) -> Bool:
    """Draft-irtf-cfrg-xchacha XChaCha20-Poly1305 AEAD open (192-bit nonce)."""
    if len(nonce24) != 24 or len(key32) != 32:
        return False
    var subkey = hchacha20(key32, nonce24.unsafe_subspan(offset=0, length=16))
    var nonce12 = Array[UInt8, 12](fill=UInt8(0))
    for i in range(8):
        nonce12[4 + i] = nonce24[16 + i]
    var ok = chacha20_poly1305_open(
        Span(subkey), Span(nonce12), aad, ct_and_tag, out_pt
    )
    secure_zero(Span(subkey))
    return ok


# ===-----------------------------------------------------------------------===#
# RFC 8032 Ed25519 Over SHA-512 (Constant-Time Signing + Strict Verification)
# ===-----------------------------------------------------------------------===#


comptime _MASK51: UInt64 = (UInt64(1) << UInt64(51)) - UInt64(1)


struct _Fe(Copyable, Defaultable, Movable, TrivialRegisterPassable):
    """Field element in GF(2^255 - 19) using 5 radix-2^51 limbs."""

    var l0: UInt64
    var l1: UInt64
    var l2: UInt64
    var l3: UInt64
    var l4: UInt64

    @inline(.always)
    def __init__(out self):
        self.l0 = 0
        self.l1 = 0
        self.l2 = 0
        self.l3 = 0
        self.l4 = 0

    @inline(.always)
    def __init__(
        out self, l0: UInt64, l1: UInt64, l2: UInt64, l3: UInt64, l4: UInt64
    ):
        self.l0 = l0
        self.l1 = l1
        self.l2 = l2
        self.l3 = l3
        self.l4 = l4

    @staticmethod
    @inline(.always)
    def zero() -> Self:
        return Self(0, 0, 0, 0, 0)

    @staticmethod
    @inline(.always)
    def one() -> Self:
        return Self(1, 0, 0, 0, 0)


comptime _FE_D = _Fe(
    UInt64(0x34DCA135978A3),
    UInt64(0x1A8283B156EBD),
    UInt64(0x5E7A26001C029),
    UInt64(0x739C663A03CBB),
    UInt64(0x52036CEE2B6FF),
)
comptime _FE_D2 = _Fe(
    UInt64(0x69B9426B2F159),
    UInt64(0x35050762ADD7A),
    UInt64(0x3CF44C0038052),
    UInt64(0x6738CC7407977),
    UInt64(0x2406D9DC56DFF),
)
comptime _FE_SQRTM1 = _Fe(
    UInt64(0x61B274A0EA0B0),
    UInt64(0x0D5A5FC8F189D),
    UInt64(0x7EF5E9CBD0C60),
    UInt64(0x78595A6804C9E),
    UInt64(0x2B8324804FC1D),
)
comptime _FE_BX = _Fe(
    UInt64(0x62D608F25D51A),
    UInt64(0x412A4B4F6592A),
    UInt64(0x75B7171A4B31D),
    UInt64(0x1FF60527118FE),
    UInt64(0x216936D3CD6E5),
)
comptime _FE_BY = _Fe(
    UInt64(0x6666666666658),
    UInt64(0x4CCCCCCCCCCCC),
    UInt64(0x1999999999999),
    UInt64(0x3333333333333),
    UInt64(0x6666666666666),
)
comptime _FE_BT = _Fe(
    UInt64(0x68AB3A5B7DDA3),
    UInt64(0x00EEA2A5EADBB),
    UInt64(0x2AF8DF483C27E),
    UInt64(0x332B375274732),
    UInt64(0x67875F0FD78B7),
)


@inline(.always)
def _fe_reduce_weak(a: _Fe) -> _Fe:
    var l0 = a.l0
    var l1 = a.l1
    var l2 = a.l2
    var l3 = a.l3
    var l4 = a.l4
    var c = l0 >> 51
    l0 &= _MASK51
    l1 += c
    c = l1 >> 51
    l1 &= _MASK51
    l2 += c
    c = l2 >> 51
    l2 &= _MASK51
    l3 += c
    c = l3 >> 51
    l3 &= _MASK51
    l4 += c
    c = l4 >> 51
    l4 &= _MASK51
    l0 += c * 19
    c = l0 >> 51
    l0 &= _MASK51
    l1 += c
    return _Fe(l0, l1, l2, l3, l4)


@inline(.always)
def _fe_add(a: _Fe, b: _Fe) -> _Fe:
    return _fe_reduce_weak(
        _Fe(a.l0 + b.l0, a.l1 + b.l1, a.l2 + b.l2, a.l3 + b.l3, a.l4 + b.l4)
    )


@inline(.always)
def _fe_sub(a: _Fe, b: _Fe) -> _Fe:
    # Add 4*p before subtracting so each limb stays strictly non-negative.
    comptime P0_4: UInt64 = UInt64(4) * ((UInt64(1) << UInt64(51)) - UInt64(19))
    comptime P1_4: UInt64 = UInt64(4) * ((UInt64(1) << UInt64(51)) - UInt64(1))
    return _fe_reduce_weak(
        _Fe(
            (a.l0 + P0_4) - b.l0,
            (a.l1 + P1_4) - b.l1,
            (a.l2 + P1_4) - b.l2,
            (a.l3 + P1_4) - b.l3,
            (a.l4 + P1_4) - b.l4,
        )
    )


@inline(.always)
def _fe_neg(a: _Fe) -> _Fe:
    return _fe_sub(_Fe.zero(), a)


@inline(.always)
def _fe_mul(a: _Fe, b: _Fe) -> _Fe:
    var a0 = UInt128(a.l0)
    var a1 = UInt128(a.l1)
    var a2 = UInt128(a.l2)
    var a3 = UInt128(a.l3)
    var a4 = UInt128(a.l4)
    var b0 = UInt128(b.l0)
    var b1 = UInt128(b.l1)
    var b2 = UInt128(b.l2)
    var b3 = UInt128(b.l3)
    var b4 = UInt128(b.l4)

    var b1_19 = b1 * 19
    var b2_19 = b2 * 19
    var b3_19 = b3 * 19
    var b4_19 = b4 * 19

    var r0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19
    var r1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19
    var r2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19
    var r3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19
    var r4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0

    comptime M128 = UInt128(_MASK51)
    var c = r0 >> 51
    var l0 = UInt64(r0 & M128)
    r1 += c
    c = r1 >> 51
    var l1 = UInt64(r1 & M128)
    r2 += c
    c = r2 >> 51
    var l2 = UInt64(r2 & M128)
    r3 += c
    c = r3 >> 51
    var l3 = UInt64(r3 & M128)
    r4 += c
    c = r4 >> 51
    var l4 = UInt64(r4 & M128)
    l0 += UInt64(c) * 19
    var c2 = l0 >> 51
    l0 &= _MASK51
    l1 += c2
    return _Fe(l0, l1, l2, l3, l4)


@inline(.always)
def _fe_sq(a: _Fe) -> _Fe:
    return _fe_mul(a, a)


def _fe_sq_n(a: _Fe, n: Int) -> _Fe:
    var r = a
    for _ in range(n):
        r = _fe_sq(r)
    return r


def _fe_pow22523(z: _Fe) -> _Fe:
    """Computes `z^((p - 5) / 8) = z^(2^252 - 3)` via fixed constant-time chain.
    """
    var t0 = _fe_sq(z)
    var t1 = _fe_sq(_fe_sq(t0))
    t1 = _fe_mul(z, t1)
    t0 = _fe_mul(t0, t1)
    t0 = _fe_sq(t0)
    t0 = _fe_mul(t1, t0)
    t1 = _fe_sq_n(t0, 5)
    t0 = _fe_mul(t1, t0)
    t1 = _fe_sq_n(t0, 10)
    t1 = _fe_mul(t1, t0)
    var t2 = _fe_sq_n(t1, 20)
    t1 = _fe_mul(t2, t1)
    t1 = _fe_sq_n(t1, 10)
    t0 = _fe_mul(t1, t0)
    t1 = _fe_sq_n(t0, 50)
    t1 = _fe_mul(t1, t0)
    t2 = _fe_sq_n(t1, 100)
    t1 = _fe_mul(t2, t1)
    t1 = _fe_sq_n(t1, 50)
    t0 = _fe_mul(t1, t0)
    t0 = _fe_sq_n(t0, 2)
    return _fe_mul(t0, z)


def _fe_invert(z: _Fe) -> _Fe:
    """Computes `z^(p - 2) = z^(2^255 - 21)` via fixed constant-time chain."""
    var t0 = _fe_sq(z)
    var t1 = _fe_sq(_fe_sq(t0))
    t1 = _fe_mul(z, t1)
    t0 = _fe_mul(t0, t1)
    var t2 = _fe_sq(t0)
    t1 = _fe_mul(t1, t2)
    t2 = _fe_sq_n(t1, 5)
    t1 = _fe_mul(t2, t1)
    t2 = _fe_sq_n(t1, 10)
    t2 = _fe_mul(t2, t1)
    var t3 = _fe_sq_n(t2, 20)
    t2 = _fe_mul(t3, t2)
    t2 = _fe_sq_n(t2, 10)
    t1 = _fe_mul(t2, t1)
    t2 = _fe_sq_n(t1, 50)
    t2 = _fe_mul(t2, t1)
    t3 = _fe_sq_n(t2, 100)
    t2 = _fe_mul(t3, t2)
    t2 = _fe_sq_n(t2, 50)
    t1 = _fe_mul(t2, t1)
    t1 = _fe_sq_n(t1, 5)
    return _fe_mul(t1, t0)


def _fe_tobytes(a_in: _Fe) -> Array[UInt8, 32]:
    """Canonical constant-time reduction mod `p = 2^255 - 19` to 32 LE bytes."""
    var a = _fe_reduce_weak(_fe_reduce_weak(a_in))
    # Compute q = (a + 19) >> 255
    var q = (a.l0 + 19) >> 51
    q = (a.l1 + q) >> 51
    q = (a.l2 + q) >> 51
    q = (a.l3 + q) >> 51
    q = (a.l4 + q) >> 51
    # If a >= p then q == 1; add 19*q and carry through, masking off bit 255.
    var l0 = a.l0 + 19 * q
    var c = l0 >> 51
    l0 &= _MASK51
    var l1 = a.l1 + c
    c = l1 >> 51
    l1 &= _MASK51
    var l2 = a.l2 + c
    c = l2 >> 51
    l2 &= _MASK51
    var l3 = a.l3 + c
    c = l3 >> 51
    l3 &= _MASK51
    var l4 = (a.l4 + c) & _MASK51

    var w0 = l0 | (l1 << 51)
    var w1 = (l1 >> 13) | (l2 << 38)
    var w2 = (l2 >> 26) | (l3 << 25)
    var w3 = (l3 >> 39) | (l4 << 12)
    var out = Array[UInt8, 32](fill=UInt8(0))
    var osp = Span(out)
    _store_u64_le(osp, 0, w0)
    _store_u64_le(osp, 8, w1)
    _store_u64_le(osp, 16, w2)
    _store_u64_le(osp, 24, w3)
    return out^


def _fe_frombytes_strict(b: Span[UInt8, _]) -> Optional[_Fe]:
    """Decodes 255-bit LE `y` strictly rejecting non-canonical `y >= 2^255 - 19`.
    """
    var w0 = _load_u64_le(b, 0)
    var w1 = _load_u64_le(b, 8)
    var w2 = _load_u64_le(b, 16)
    var w3 = _load_u64_le(b, 24) & UInt64(0x7FFFFFFFFFFFFFFF)
    # Check strictly < p = (0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff)
    var ge_p = (
        w3 == UInt64(0x7FFFFFFFFFFFFFFF)
        and w2 == UInt64(0xFFFFFFFFFFFFFFFF)
        and w1 == UInt64(0xFFFFFFFFFFFFFFFF)
        and w0 >= UInt64(0xFFFFFFFFFFFFFFED)
    )
    if ge_p:
        return None
    var l0 = w0 & _MASK51
    var l1 = ((w0 >> 51) | (w1 << 13)) & _MASK51
    var l2 = ((w1 >> 38) | (w2 << 26)) & _MASK51
    var l3 = ((w2 >> 25) | (w3 << 39)) & _MASK51
    var l4 = (w3 >> 12) & _MASK51
    return Optional(_Fe(l0, l1, l2, l3, l4))


@inline(.always)
def _fe_is_zero(a: _Fe) -> Bool:
    var b = _fe_tobytes(a)
    var acc: UInt8 = 0
    for i in range(32):
        acc |= b[i]
    return acc == 0


@inline(.always)
def _fe_eq(a: _Fe, b: _Fe) -> Bool:
    var ba = _fe_tobytes(a)
    var bb = _fe_tobytes(b)
    return constant_time_eq(Span(ba), Span(bb))


@inline(.always)
def _fe_select_ct(mask: UInt64, a: _Fe, b: _Fe) -> _Fe:
    return _Fe(
        _ct_select_u64(mask, a.l0, b.l0),
        _ct_select_u64(mask, a.l1, b.l1),
        _ct_select_u64(mask, a.l2, b.l2),
        _ct_select_u64(mask, a.l3, b.l3),
        _ct_select_u64(mask, a.l4, b.l4),
    )


struct _GeExt(Copyable, Defaultable, Movable, TrivialRegisterPassable):
    """Extended twisted Edwards coordinates `(X, Y, Z, T)` (`x=X/Z, y=Y/Z, xy=T/Z`).
    """

    var X: _Fe
    var Y: _Fe
    var Z: _Fe
    var T: _Fe

    @inline(.always)
    def __init__(out self):
        self.X = _Fe.zero()
        self.Y = _Fe.one()
        self.Z = _Fe.one()
        self.T = _Fe.zero()

    @inline(.always)
    def __init__(out self, X: _Fe, Y: _Fe, Z: _Fe, T: _Fe):
        self.X = X
        self.Y = Y
        self.Z = Z
        self.T = T

    @staticmethod
    @inline(.always)
    def identity() -> Self:
        return Self(_Fe.zero(), _Fe.one(), _Fe.one(), _Fe.zero())

    @staticmethod
    @inline(.always)
    def basepoint() -> Self:
        return Self(_FE_BX, _FE_BY, _Fe.one(), _FE_BT)


@inline(.always)
def _ge_select_ct(mask: UInt64, a: _GeExt, b: _GeExt) -> _GeExt:
    return _GeExt(
        _fe_select_ct(mask, a.X, b.X),
        _fe_select_ct(mask, a.Y, b.Y),
        _fe_select_ct(mask, a.Z, b.Z),
        _fe_select_ct(mask, a.T, b.T),
    )


def _ge_add(p: _GeExt, q: _GeExt) -> _GeExt:
    """Complete unified twisted Edwards addition (`a = -1`, valid for all points & doubling).
    """
    var A = _fe_mul(_fe_sub(p.Y, p.X), _fe_sub(q.Y, q.X))
    var B = _fe_mul(_fe_add(p.Y, p.X), _fe_add(q.Y, q.X))
    var C = _fe_mul(_fe_mul(p.T, _FE_D2), q.T)
    var zz = _fe_mul(p.Z, q.Z)
    var D = _fe_add(zz, zz)
    var E = _fe_sub(B, A)
    var F = _fe_sub(D, C)
    var G = _fe_add(D, C)
    var H = _fe_add(B, A)
    return _GeExt(
        _fe_mul(E, F),
        _fe_mul(G, H),
        _fe_mul(F, G),
        _fe_mul(E, H),
    )


def _ge_double(p: _GeExt) -> _GeExt:
    """Dedicated twisted Edwards doubling (`a = -1`)."""
    var A = _fe_sq(p.X)
    var B = _fe_sq(p.Y)
    var zz = _fe_sq(p.Z)
    var C = _fe_add(zz, zz)
    var H = _fe_add(A, B)
    var xy = _fe_add(p.X, p.Y)
    var E = _fe_sub(H, _fe_sq(xy))
    var G = _fe_sub(A, B)
    var F = _fe_add(C, G)
    return _GeExt(
        _fe_mul(E, F),
        _fe_mul(G, H),
        _fe_mul(F, G),
        _fe_mul(E, H),
    )


def _ge_tobytes(p: _GeExt) -> Array[UInt8, 32]:
    """Encodes an Edwards point to canonical 32 bytes (RFC 8032 §5.1.2)."""
    var recip = _fe_invert(p.Z)
    var x = _fe_mul(p.X, recip)
    var y = _fe_mul(p.Y, recip)
    var out = _fe_tobytes(y)
    var xb = _fe_tobytes(x)
    out[31] |= (xb[0] & UInt8(1)) << UInt8(7)
    return out^


def _ge_frombytes_strict(b: Span[UInt8, _]) -> Optional[_GeExt]:
    """Strict RFC 8032 §5.1.3 canonical point decoder.

    Rejects:
      - Non-canonical `y >= 2^255 - 19`
      - Points not on the curve
      - Non-canonical negative zero (`x == 0` with sign bit `== 1`)
    """
    if len(b) != 32:
        return None
    var y_opt = _fe_frombytes_strict(b)
    guard case .some(y) = y_opt else:
        return None
    var sign_bit = (b[31] >> UInt8(7)) & UInt8(1)
    var y2 = _fe_sq(y)
    var u = _fe_sub(y2, _Fe.one())
    var v = _fe_add(_fe_mul(_FE_D, y2), _Fe.one())
    var v2 = _fe_sq(v)
    var v3 = _fe_mul(v2, v)
    var v4 = _fe_sq(v2)
    var v7 = _fe_mul(v4, v3)
    var x = _fe_mul(_fe_mul(u, v3), _fe_pow22523(_fe_mul(u, v7)))

    var vx2 = _fe_mul(v, _fe_sq(x))
    if not _fe_eq(vx2, u):
        if _fe_eq(vx2, _fe_neg(u)):
            x = _fe_mul(x, _FE_SQRTM1)
        else:
            return None

    var x_bytes = _fe_tobytes(x)
    var x_is_zero = _fe_is_zero(x)
    if x_is_zero and sign_bit != 0:
        return None
    if (x_bytes[0] & UInt8(1)) != sign_bit:
        x = _fe_neg(x)
    return Optional(_GeExt(x, y, _Fe.one(), _fe_mul(x, y)))


def _ge_is_identity(p: _GeExt) -> Bool:
    """Tests whether `p == (0, 1)` in projective coordinates (`X == 0` and `Y == Z`).
    """
    return _fe_is_zero(p.X) and _fe_eq(p.Y, p.Z)


def _ge_is_small_order(p: _GeExt) -> Bool:
    """Returns `True` iff `8 * p == Identity` (detects all 8 small-order torsion points).
    """
    var p2 = _ge_double(p)
    var p4 = _ge_double(p2)
    var p8 = _ge_double(p4)
    return _ge_is_identity(p8)


def _ge_scalarmult_ct(scalar32: Span[UInt8, _], base: _GeExt) -> _GeExt:
    """Constant-time 4-bit fixed-window scalar multiplication with compiler barriers.

    Always performs identical table scans, doublings, and complete additions
    for every 4-bit nibble regardless of secret scalar bits.
    """
    var table = Array[_GeExt, 16](fill=_GeExt.identity())
    table[0] = _GeExt.identity()
    table[1] = base
    for j in range(2, 16):
        table[j] = _ge_add(table[j - 1], base)

    var acc = _GeExt.identity()
    var byte_idx = 31
    while byte_idx >= 0:
        var sb = UInt64(scalar32[byte_idx])
        # High nibble
        var hi = (sb >> UInt64(4)) & UInt64(0xF)
        acc = _ge_double(acc)
        acc = _ge_double(acc)
        acc = _ge_double(acc)
        acc = _ge_double(acc)
        var picked_hi = _GeExt.identity()
        for j in range(16):
            var eq = _ct_eq_mask_u64(UInt64(j), hi)
            picked_hi = _ge_select_ct(eq, table[j], picked_hi)
        acc = _ge_add(acc, picked_hi)

        # Low nibble
        var lo = sb & UInt64(0xF)
        acc = _ge_double(acc)
        acc = _ge_double(acc)
        acc = _ge_double(acc)
        acc = _ge_double(acc)
        var picked_lo = _GeExt.identity()
        for j in range(16):
            var eq = _ct_eq_mask_u64(UInt64(j), lo)
            picked_lo = _ge_select_ct(eq, table[j], picked_lo)
        acc = _ge_add(acc, picked_lo)

        byte_idx -= 1
    return acc


# Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493
comptime _L0: UInt64 = UInt64(0x5812631A5CF5D3ED)
comptime _L1: UInt64 = UInt64(0x14DEF9DEA2F79CD6)
comptime _L2: UInt64 = UInt64(0x0000000000000000)
comptime _L3: UInt64 = UInt64(0x1000000000000000)


def _sc_sub_l_ct(
    r0: UInt64, r1: UInt64, r2: UInt64, r3: UInt64
) -> Tuple[UInt64, UInt64, UInt64, UInt64, UInt64]:
    """Computes `(r - L, borrow)` for 256-bit `r` in 4 x UInt64 limbs."""
    var d0 = r0 - _L0
    var b0 = UInt64(1) if r0 < _L0 else UInt64(0)

    var s1 = _L1 + b0
    var c1 = UInt64(1) if s1 < _L1 else UInt64(0)
    var d1 = r1 - s1
    var b1 = (UInt64(1) if r1 < s1 else UInt64(0)) | c1

    var s2 = _L2 + b1
    var d2 = r2 - s2
    var b2 = UInt64(1) if r2 < s2 else UInt64(0)

    var s3 = _L3 + b2
    var d3 = r3 - s3
    var b3 = UInt64(1) if r3 < s3 else UInt64(0)
    return (d0, d1, d2, d3, b3)


def _sc_is_canonical(s32: Span[UInt8, _]) -> Bool:
    """Returns `True` iff 256-bit little-endian `s32` satisfies `0 <= s < L`."""
    if len(s32) != 32:
        return False
    var w0 = _load_u64_le(s32, 0)
    var w1 = _load_u64_le(s32, 8)
    var w2 = _load_u64_le(s32, 16)
    var w3 = _load_u64_le(s32, 24)
    var _, _, _, _, borrow = _sc_sub_l_ct(w0, w1, w2, w3)
    return borrow != 0


def _sc_reduce512(s64: Span[UInt8, _]) -> Array[UInt8, 32]:
    """Constant-time exact reduction of 512-bit little-endian integer mod `L`.
    """
    var r0: UInt64 = 0
    var r1: UInt64 = 0
    var r2: UInt64 = 0
    var r3: UInt64 = 0
    var bit_idx = 511
    while bit_idx >= 0:
        var bit = UInt64((s64[bit_idx >> 3] >> UInt8(bit_idx & 7)) & UInt8(1))
        r3 = (r3 << UInt64(1)) | (r2 >> UInt64(63))
        r2 = (r2 << UInt64(1)) | (r1 >> UInt64(63))
        r1 = (r1 << UInt64(1)) | (r0 >> UInt64(63))
        r0 = (r0 << UInt64(1)) | bit

        var d0, d1, d2, d3, borrow = _sc_sub_l_ct(r0, r1, r2, r3)
        var mask = _ct_mask_u64(UInt64(1) - borrow)
        r0 = _ct_select_u64(mask, d0, r0)
        r1 = _ct_select_u64(mask, d1, r1)
        r2 = _ct_select_u64(mask, d2, r2)
        r3 = _ct_select_u64(mask, d3, r3)
        bit_idx -= 1

    var out = Array[UInt8, 32](fill=UInt8(0))
    var osp = Span(out)
    _store_u64_le(osp, 0, r0)
    _store_u64_le(osp, 8, r1)
    _store_u64_le(osp, 16, r2)
    _store_u64_le(osp, 24, r3)
    return out^


def _sc_muladd(
    a32: Span[UInt8, _], b32: Span[UInt8, _], c32: Span[UInt8, _]
) -> Array[UInt8, 32]:
    """Constant-time `(a * b + c) mod L` over 256-bit little-endian scalars."""
    var a = Array[UInt64, 4](fill=UInt64(0))
    var b = Array[UInt64, 4](fill=UInt64(0))
    var c = Array[UInt64, 4](fill=UInt64(0))
    for i in range(4):
        a[i] = _load_u64_le(a32, i * 8)
        b[i] = _load_u64_le(b32, i * 8)
        c[i] = _load_u64_le(c32, i * 8)

    var prod = Array[UInt64, 8](fill=UInt64(0))
    for i in range(4):
        var carry: UInt128 = 0
        for j in range(4):
            var acc = (
                UInt128(a[i]) * UInt128(b[j]) + UInt128(prod[i + j]) + carry
            )
            prod[i + j] = UInt64(acc & UInt128(0xFFFFFFFFFFFFFFFF))
            carry = acc >> 64
        prod[i + 4] = UInt64(carry)

    var add_carry: UInt128 = 0
    for i in range(4):
        var acc = UInt128(prod[i]) + UInt128(c[i]) + add_carry
        prod[i] = UInt64(acc & UInt128(0xFFFFFFFFFFFFFFFF))
        add_carry = acc >> 64
    for i in range(4, 8):
        var acc = UInt128(prod[i]) + add_carry
        prod[i] = UInt64(acc & UInt128(0xFFFFFFFFFFFFFFFF))
        add_carry = acc >> 64

    var raw64 = Array[UInt8, 64](fill=UInt8(0))
    var rsp = Span(raw64)
    for i in range(8):
        _store_u64_le(rsp, i * 8, prod[i])
    var out = _sc_reduce512(Span(raw64))
    secure_zero(Span(raw64))
    return out^


def _ed25519_clamp_scalar(mut s32: Array[UInt8, 32]):
    s32[0] &= UInt8(248)
    s32[31] &= UInt8(127)
    s32[31] |= UInt8(64)


def ed25519_public_key(seed32: Span[UInt8, _]) raises Error -> Array[UInt8, 32]:
    """Derives the 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed.
    """
    if len(seed32) != 32:
        raise Error("Ed25519 seed must be exactly 32 bytes")
    var h = sha512(seed32)
    var scalar = Array[UInt8, 32](fill=UInt8(0))
    for i in range(32):
        scalar[i] = h[i]
    _ed25519_clamp_scalar(scalar)
    var pt = _ge_scalarmult_ct(Span(scalar), _GeExt.basepoint())
    var pub = _ge_tobytes(pt)
    secure_zero(Span(h))
    secure_zero(Span(scalar))
    return pub^


def ed25519_sign(
    seed32: Span[UInt8, _], msg: Span[UInt8, _]
) raises Error -> Array[UInt8, 64]:
    """Signs `msg` using RFC 8032 Ed25519 (SHA-512 + constant-time scalar multiplication).
    """
    if len(seed32) != 32:
        raise Error("Ed25519 seed must be exactly 32 bytes")
    var h = sha512(seed32)
    var a_scalar = Array[UInt8, 32](fill=UInt8(0))
    for i in range(32):
        a_scalar[i] = h[i]
    _ed25519_clamp_scalar(a_scalar)

    var pub = _ge_tobytes(_ge_scalarmult_ct(Span(a_scalar), _GeExt.basepoint()))

    var r_hasher = Sha512()
    r_hasher.update(Span(h).unsafe_subspan(offset=32, length=32))
    r_hasher.update(msg)
    var r_digest = r_hasher^.finalize()
    var r_scalar = _sc_reduce512(Span(r_digest))

    var R_bytes = _ge_tobytes(
        _ge_scalarmult_ct(Span(r_scalar), _GeExt.basepoint())
    )

    var k_hasher = Sha512()
    k_hasher.update(Span(R_bytes))
    k_hasher.update(Span(pub))
    k_hasher.update(msg)
    var k_digest = k_hasher^.finalize()
    var k_scalar = _sc_reduce512(Span(k_digest))

    var S_bytes = _sc_muladd(Span(k_scalar), Span(a_scalar), Span(r_scalar))

    var sig = Array[UInt8, 64](fill=UInt8(0))
    for i in range(32):
        sig[i] = R_bytes[i]
        sig[32 + i] = S_bytes[i]

    secure_zero(Span(h))
    secure_zero(Span(a_scalar))
    secure_zero(Span(r_digest))
    secure_zero(Span(r_scalar))
    secure_zero(Span(k_digest))
    secure_zero(Span(k_scalar))
    return sig^


def ed25519_verify(
    pub32: Span[UInt8, _], msg: Span[UInt8, _], sig64: Span[UInt8, _]
) -> Bool:
    """Strict RFC 8032 / Wycheproof Ed25519 signature verification.

    Explicitly rejects:
      - Invalid lengths (`len(pub32) != 32` or `len(sig64) != 64`)
      - Non-canonical scalar `S >= L`
      - Non-canonical point encodings (`y >= 2^255 - 19` or negative zero `x=0, sign=1`)
      - Small-order torsion public keys `A` and small-order `R` (`8*P == O`)
      - Any signature failing the exact un-cofactored equation `[S]B == R + [k]A`
    """
    if len(pub32) != 32 or len(sig64) != 64:
        return False

    var R_enc = sig64.unsafe_subspan(offset=0, length=32)
    var S_enc = sig64.unsafe_subspan(offset=32, length=32)
    if not _sc_is_canonical(S_enc):
        return False

    var A_opt = _ge_frombytes_strict(pub32)
    guard case .some(A) = A_opt else:
        return False
    if _ge_is_small_order(A):
        return False

    var R_opt = _ge_frombytes_strict(R_enc)
    guard case .some(R) = R_opt else:
        return False
    if _ge_is_small_order(R):
        return False

    var k_hasher = Sha512()
    k_hasher.update(R_enc)
    k_hasher.update(pub32)
    k_hasher.update(msg)
    var k_digest = k_hasher^.finalize()
    var k_scalar = _sc_reduce512(Span(k_digest))

    var sB = _ge_scalarmult_ct(S_enc, _GeExt.basepoint())
    var kA = _ge_scalarmult_ct(Span(k_scalar), A)
    var R_plus_kA = _ge_add(R, kA)

    var lhs = _ge_tobytes(sB)
    var rhs = _ge_tobytes(R_plus_kA)
    return constant_time_eq(Span(lhs), Span(rhs))


# ===-----------------------------------------------------------------------===#
# Strict Unpadded RFC 4648 §5 Base64url (`JWT`, Signed/Encrypted Cookies, CSRF)
# ===-----------------------------------------------------------------------===#


comptime _B64URL_ALPHABET: StaticString = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


def base64url_encode_into(data: Span[UInt8, _], mut out: BytesMut):
    """Appends RFC 4648 §5 unpadded base64url encoding of `data` into `out`."""
    var n = len(data)
    if n == 0:
        return
    var alpha = _B64URL_ALPHABET.as_bytes()
    out.reserve(((n + 2) // 3) * 4)
    var i = 0
    while i + 3 <= n:
        var v = (
            (UInt32(data[i]) << UInt32(16))
            | (UInt32(data[i + 1]) << UInt32(8))
            | UInt32(data[i + 2])
        )
        out.push(alpha[Int((v >> UInt32(18)) & UInt32(0x3F))])
        out.push(alpha[Int((v >> UInt32(12)) & UInt32(0x3F))])
        out.push(alpha[Int((v >> UInt32(6)) & UInt32(0x3F))])
        out.push(alpha[Int(v & UInt32(0x3F))])
        i += 3
    var rem = n - i
    if rem == 1:
        var v = UInt32(data[i]) << UInt32(16)
        out.push(alpha[Int((v >> UInt32(18)) & UInt32(0x3F))])
        out.push(alpha[Int((v >> UInt32(12)) & UInt32(0x3F))])
    elif rem == 2:
        var v = (UInt32(data[i]) << UInt32(16)) | (
            UInt32(data[i + 1]) << UInt32(8)
        )
        out.push(alpha[Int((v >> UInt32(18)) & UInt32(0x3F))])
        out.push(alpha[Int((v >> UInt32(12)) & UInt32(0x3F))])
        out.push(alpha[Int((v >> UInt32(6)) & UInt32(0x3F))])


def base64url_encode(data: Span[UInt8, _]) -> String:
    var bm = BytesMut(capacity=((len(data) + 2) // 3) * 4)
    base64url_encode_into(data, bm)
    return String(unsafe_from_utf8=bm.as_span())


@inline(.always)
def _b64url_val(b: UInt8) -> Int:
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return Int(b - UInt8(ord("A")))
    if b >= UInt8(ord("a")) and b <= UInt8(ord("z")):
        return Int(b - UInt8(ord("a"))) + 26
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return Int(b - UInt8(ord("0"))) + 52
    if b == UInt8(ord("-")):
        return 62
    if b == UInt8(ord("_")):
        return 63
    return -1


def base64url_decode(encoded: Span[UInt8, _]) raises Error -> List[UInt8]:
    """Strict RFC 4648 §5 unpadded base64url decoder rejecting padding and non-zero trailing bits.
    """
    var n = len(encoded)
    var rem = n & 3
    if rem == 1:
        raise Error("invalid base64url length")
    var out_len = (n >> 2) * 3 + (1 if rem == 2 else (2 if rem == 3 else 0))
    var out = List[UInt8](capacity=out_len)
    var i = 0
    while i + 4 <= n:
        var c0 = _b64url_val(encoded[i])
        var c1 = _b64url_val(encoded[i + 1])
        var c2 = _b64url_val(encoded[i + 2])
        var c3 = _b64url_val(encoded[i + 3])
        if (c0 | c1 | c2 | c3) < 0:
            raise Error("invalid base64url character")
        var v = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3
        out.append(UInt8((v >> 16) & 0xFF))
        out.append(UInt8((v >> 8) & 0xFF))
        out.append(UInt8(v & 0xFF))
        i += 4
    if rem == 2:
        var c0 = _b64url_val(encoded[i])
        var c1 = _b64url_val(encoded[i + 1])
        if (c0 | c1) < 0:
            raise Error("invalid base64url character")
        if (c1 & 0x0F) != 0:
            raise Error("non-canonical base64url trailing bits")
        out.append(UInt8(((c0 << 2) | (c1 >> 4)) & 0xFF))
    elif rem == 3:
        var c0 = _b64url_val(encoded[i])
        var c1 = _b64url_val(encoded[i + 1])
        var c2 = _b64url_val(encoded[i + 2])
        if (c0 | c1 | c2) < 0:
            raise Error("invalid base64url character")
        if (c2 & 0x03) != 0:
            raise Error("non-canonical base64url trailing bits")
        var v = (c0 << 10) | (c1 << 4) | (c2 >> 2)
        out.append(UInt8((v >> 8) & 0xFF))
        out.append(UInt8(v & 0xFF))
    return out^
