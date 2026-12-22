"""Shard-local non-atomic reference counting (`LocalRc` re-export) and zero-alloc `ResponseScratchPool`.

Designed exclusively for thread-per-core P-shard execution (`!Send`):
- `LocalRc[T]` is re-exported from `perno` (non-atomic `!Send` reference counting,
  satisfying `perno_http`'s `Service: Copyable & Deinitable` contract for HTTP/2
  stream cloning without cross-core atomics).
- `ResponseScratchPool` maintains a ring of pre-allocated `BytesMut(65536)` slabs
  reclaimed in place via `BytesMut.reclaim_if_unique()` once prior responses are
  sent and dropped (`alloc_spy == 0`).
"""

from std.collections import Array
from std.memory import MutPointer, Pointer

from perno import LocalRc
from perno.bytes import Bytes, BytesMut, BytesSlabPool
from perno.spi import Io, random_u64


# ===-----------------------------------------------------------------------===#
# RequestId Zero-Alloc Hex Formatting Helpers
# ===-----------------------------------------------------------------------===#


comptime REQUEST_ID_HEX_LEN: Int = 32
comptime _HEX_DIGITS: StaticString = "0123456789abcdef"


def _default_epoch_salt() -> UInt64:
    """Seeds per-pool request-ID epoch salt from OS CSPRNG (`perno.spi.random_u64`).
    """
    try:
        return random_u64()
    except:
        return UInt64(0x5045524E4F574542)


@inline(.always)
def format_hex_u64(val: UInt64, mut dst: Array[UInt8, 32], offset: Int):
    """Writes 16 lowercase hex digits of `val` into `dst[offset : offset + 16]`.
    """
    var digits = _HEX_DIGITS.as_bytes()
    for i in range(16):
        var shift = UInt64((15 - i) * 4)
        var nib = Int((val >> shift) & 0xF)
        dst[offset + i] = digits[nib]


@inline(.always)
def format_request_id_inline(
    shard_id: Int, seq: UInt64, epoch_salt: UInt64 = UInt64(0)
) -> Array[UInt8, 32]:
    """Formats a deterministic 32-hex-char request ID on the stack (0 allocations).
    """
    var buf = Array[UInt8, 32](fill=UInt8(ord("0")))
    var high = (UInt64(shard_id & 0xFFFF) << 48) ^ (
        epoch_salt & 0x0000FFFFFFFFFFFF
    )
    format_hex_u64(high, buf, 0)
    format_hex_u64(seq, buf, 16)
    return buf^


# ===-----------------------------------------------------------------------===#
# ResponseScratchPool (Ring of Reusable 64 KiB BytesMut Slabs)
# ===-----------------------------------------------------------------------===#


struct ResponseScratchPool(Defaultable, Deinitable, Movable):
    """Shard-local ring of pre-allocated `BytesMut(65536)` slabs (`alloc_spy == 0`).

    Each `acquire_slab(min_bytes)` selects the next slab in the ring, resets its
    view length to 0, reclaims unique ownership via `BytesMut.reclaim_if_unique()`,
    and reserves `min_bytes` only if `spare_capacity() < min_bytes`. Once prior
    responses from `ring_size` calls ago have been written and dropped, the block
    refcount returns to `1` and the exact same 64 KiB block is reused in place
    with zero `malloc`/`free` calls.
    """

    comptime DEFAULT_SLAB_SIZE: Int = 65536
    comptime DEFAULT_RING_SIZE: Int = 32
    comptime DEFAULT_MAX_RETAINED_SLAB_BYTES: Int = 512 * 1024

    var slabs: List[BytesMut]
    var cursor: Int
    var slab_size: Int
    var max_retained_slab_bytes: Int
    var shard_id: Int
    var request_id_seq: UInt64
    var epoch_salt: UInt64
    var _salt_needs_io_seed: Bool

    def __init__(out self):
        self = Self(
            slab_size=Self.DEFAULT_SLAB_SIZE,
            ring_size=Self.DEFAULT_RING_SIZE,
            max_retained_slab_bytes=Self.DEFAULT_MAX_RETAINED_SLAB_BYTES,
            shard_id=0,
            epoch_salt=None,
        )

    def __init__(
        out self,
        *,
        slab_size: Int = Self.DEFAULT_SLAB_SIZE,
        ring_size: Int = Self.DEFAULT_RING_SIZE,
        max_retained_slab_bytes: Int = Self.DEFAULT_MAX_RETAINED_SLAB_BYTES,
        shard_id: Int = 0,
        epoch_salt: Optional[UInt64] = None,
        defer_io_salt_seed: Bool = False,
    ):
        var sz = slab_size if slab_size >= 64 else 64
        var count = ring_size if ring_size >= 1 else 1
        self.slabs = List[BytesMut](capacity=count)
        if sz >= 4096:
            var pool = BytesSlabPool(slab_size=sz, max_slabs=count)
            for _ in range(count):
                self.slabs.append(pool.acquire(sz))
        else:
            for _ in range(count):
                self.slabs.append(BytesMut(capacity=sz))
        self.cursor = 0
        self.slab_size = sz
        if max_retained_slab_bytes <= 0:
            self.max_retained_slab_bytes = 0
        elif max_retained_slab_bytes < sz:
            self.max_retained_slab_bytes = sz
        else:
            self.max_retained_slab_bytes = max_retained_slab_bytes
        self.shard_id = shard_id
        self.request_id_seq = UInt64(0)
        if case .some(salt) = epoch_salt:
            self.epoch_salt = salt
            self._salt_needs_io_seed = False
        elif defer_io_salt_seed:
            self.epoch_salt = UInt64(0)
            self._salt_needs_io_seed = True
        else:
            self.epoch_salt = _default_epoch_salt()
            self._salt_needs_io_seed = False

    @inline(.always)
    def ensure_salt_seeded[I: Io](mut self, mut io: I):
        """Seeds `epoch_salt` once via `io.io_fill_random` (deterministic under `SimProactor`, CSPRNG live).
        """
        if not self._salt_needs_io_seed:
            return
        self._salt_needs_io_seed = False
        var raw = Array[UInt8, 8](fill=UInt8(0))
        try:
            io.io_fill_random(Span(raw))
            var v: UInt64 = 0
            for i in range(8):
                v |= UInt64(raw[i]) << UInt64(i * 8)
            self.epoch_salt = v
        except:
            self.epoch_salt = _default_epoch_salt()

    @inline(.always)
    def ring_len(self) -> Int:
        return len(self.slabs)

    @inline(.always)
    def total_retained_bytes(self) -> Int:
        """Returns the sum of backing capacities across all slabs in the ring.
        """
        var total = 0
        for i in range(len(self.slabs)):
            total += self.slabs[i].capacity()
        return total

    @inline(.always)
    def acquire_slab(
        mut self, min_bytes: Int = 4096
    ) -> MutPointer[BytesMut, origin_of(self)]:
        """Selects the next slab in the ring and ensures at least `min_bytes` capacity.

        If a previously oversized slab exceeds `max_retained_slab_bytes` and the
        new request fits within baseline `slab_size`, the oversized buffer is
        replaced with a fresh baseline slab so high-water spikes do not stay
        pinned indefinitely.
        """
        var idx = self.cursor
        var next_idx = idx + 1
        if next_idx >= len(self.slabs):
            next_idx = 0
        self.cursor = next_idx

        var need = min_bytes if min_bytes > 0 else 1
        var ptr = Pointer(to=self.slabs[idx]).unsafe_origin_cast[
            origin_of(self)
        ]()
        ptr[].clear()
        _ = ptr[].reclaim_if_unique()
        if (
            self.max_retained_slab_bytes > 0
            and ptr[].capacity() > self.max_retained_slab_bytes
            and need <= self.slab_size
        ):
            ptr[] = BytesMut(capacity=self.slab_size)
        if ptr[].spare_capacity() < need:
            ptr[].reserve(need)
        return ptr

    @inline(.always)
    def next_request_id_inline(mut self) -> Array[UInt8, 32]:
        """Generates the next 32-byte hex request ID in an inline stack array.
        """
        self.request_id_seq += UInt64(1)
        return format_request_id_inline(
            self.shard_id, self.request_id_seq, self.epoch_salt
        )

    @inline(.always)
    def next_request_id_bytes(mut self) -> Bytes:
        """Formats the next 32-byte hex request ID into a pooled slab (`alloc_spy == 0`).
        """
        var arr = self.next_request_id_inline()
        var slab = self.acquire_slab(REQUEST_ID_HEX_LEN)
        slab[].extend(Span(arr))
        return slab[].split_to(REQUEST_ID_HEX_LEN).freeze()

    @inline(.always)
    def copy_bytes_into_slab(mut self, data: Span[UInt8, _]) -> Bytes:
        """Copies `data` into a pooled slab and returns an immutable `Bytes` slice.
        """
        var n = len(data)
        if n == 0:
            return Bytes()
        var slab = self.acquire_slab(n)
        slab[].extend(data)
        return slab[].split_to(n).freeze()
