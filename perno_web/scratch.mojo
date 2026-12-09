"""Shard-local non-atomic reference counting (`LocalRc`) and zero-alloc `ResponseScratchPool`.

Designed exclusively for thread-per-core P-shard execution (`!Send`):
- `LocalRc[T]` uses non-atomic reference counting (`!Send`), preventing shard-local
  resources from crossing thread boundaries while satisfying `perno_http`'s
  `Service: Copyable & Deinitable` contract for HTTP/2 stream cloning.
- `ResponseScratchPool` maintains a ring of pre-allocated `BytesMut(65536)` slabs.
  On steady-state hot paths, serialized JSON/response/request-id slices (`Bytes`)
  are split off (`split_to(n).freeze()`) and dropped when `HttpServer` finishes
  writing the response, returning each block's refcount to `1` so `reserve()`
  reclaims the exact same slab in-place with zero heap allocations (`alloc_spy == 0`).
"""

from std.collections import Array
from std.memory import Allocation, Layout, MutPointer, Pointer, alloc, dealloc

from perno.bytes import Bytes, BytesMut


# ===-----------------------------------------------------------------------===#
# LocalRc[T] (!Send Non-Atomic Reference-Counted Handle)
# ===-----------------------------------------------------------------------===#


struct _LocalRcBox[T: Movable & Deinitable](not Movable):
    var refcount: Int
    var value: Self.T

    def __init__(out self, var value: Self.T):
        self.refcount = 1
        self.value = value^


struct LocalRc[T: Movable & Deinitable](Copyable, Deinitable, Movable):
    """Non-atomic, explicitly `!Send` shard-local reference-counted pointer."""

    var _ptr: Optional[MutPointer[_LocalRcBox[Self.T], MutUntrackedOrigin]]

    def __init__(out self, var value: Self.T):
        var a = alloc(Layout[_LocalRcBox[Self.T]].single())
        var ptr = a^.unsafe_leak()
        Pointer(to=ptr[].refcount).unsafe_write(1)
        Pointer(to=ptr[].value).unsafe_write(value^)
        self._ptr = Optional(ptr)

    @inline(.always)
    def __init__(out self, *, copy: Self):
        if case .some(p) = copy._ptr:
            p[].refcount += 1
        self._ptr = copy._ptr

    @inline(.always)
    def __init__(out self, *, deinit move: Self):
        self._ptr = move._ptr

    def __deinit__(deinit self):
        if case .some(p) = self._ptr:
            p[].refcount -= 1
            if p[].refcount == 0:
                _ = Pointer(to=p[].value).unsafe_take_pointee()
                dealloc(
                    Allocation[_LocalRcBox[Self.T]](
                        unsafe_owned_ptr=p,
                        layout=Layout[_LocalRcBox[Self.T]].single(),
                    )
                )

    @inline(.always)
    def get(ref self) -> ref[self] Self.T:
        return self._ptr.unsafe_value()[].value

    @inline(.always)
    def as_mut_ptr(mut self) -> MutPointer[Self.T, MutUntrackedOrigin]:
        return Pointer(to=self._ptr.unsafe_value()[].value).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()

    @inline(.always)
    def strong_count(self) -> Int:
        if case .some(p) = self._ptr:
            return p[].refcount
        return 0


# ===-----------------------------------------------------------------------===#
# RequestId Zero-Alloc Hex Formatting Helpers
# ===-----------------------------------------------------------------------===#


comptime REQUEST_ID_HEX_LEN: Int = 32
comptime _HEX_DIGITS: StaticString = "0123456789abcdef"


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
    view length to 0, and calls `reserve(min_bytes)` if `spare_capacity() < min_bytes`.
    Once prior responses from `ring_size` calls ago have been written and dropped,
    the block refcount returns to `1` and `BytesMut.reserve()` reclaims the entire
    64 KiB block in place with zero `malloc`/`free` calls.
    """

    comptime DEFAULT_SLAB_SIZE: Int = 65536
    comptime DEFAULT_RING_SIZE: Int = 32

    var slabs: List[BytesMut]
    var cursor: Int
    var slab_size: Int
    var shard_id: Int
    var request_id_seq: UInt64
    var epoch_salt: UInt64

    def __init__(out self):
        self = Self(
            slab_size=Self.DEFAULT_SLAB_SIZE,
            ring_size=Self.DEFAULT_RING_SIZE,
            shard_id=0,
            epoch_salt=UInt64(0x5045524E4F574542),
        )

    def __init__(
        out self,
        *,
        slab_size: Int = Self.DEFAULT_SLAB_SIZE,
        ring_size: Int = Self.DEFAULT_RING_SIZE,
        shard_id: Int = 0,
        epoch_salt: UInt64 = UInt64(0x5045524E4F574542),
    ):
        var sz = slab_size if slab_size >= 4096 else 4096
        var count = ring_size if ring_size >= 1 else 1
        self.slabs = List[BytesMut](capacity=count)
        for _ in range(count):
            self.slabs.append(BytesMut(capacity=sz))
        self.cursor = 0
        self.slab_size = sz
        self.shard_id = shard_id
        self.request_id_seq = UInt64(0)
        self.epoch_salt = epoch_salt

    @inline(.always)
    def ring_len(self) -> Int:
        return len(self.slabs)

    @inline(.always)
    def acquire_slab(
        mut self, min_bytes: Int = 4096
    ) -> MutPointer[BytesMut, origin_of(self)]:
        """Selects the next slab in the ring and ensures at least `min_bytes` capacity.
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
