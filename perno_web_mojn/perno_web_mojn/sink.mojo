"""Zero-copy `ByteBufferSink` adapter bridging `mojn` serialization directly into `perno.bytes.BytesMut`."""

from std.memory import MutPointer, Pointer

from mojn import (
    DEFAULT_SCHEMA_MAX_DEPTH,
    ByteBufferSink,
    JsonError,
    write_json_pretty_to_sink,
    write_json_schema,
    write_json_to_sink,
)
from perno.bytes import BytesMut


struct _BytesMutSink(ByteBufferSink, Movable):
    """Zero-copy `mojn.ByteBufferSink` writing directly into `BytesMut` spare capacity.

    Uses `BytesMut.writable_spare_span(min_cap)` and `BytesMut.commit_written(n)`
    so `mojn`'s SIMD serializer writes directly into a shard-local
    `ResponseScratchPool` slab with zero intermediate copies and zero heap
    allocations (`alloc_spy == 0`).
    """

    var _buf: MutPointer[BytesMut, MutUnsafeUntrackedOrigin]

    @inline(.always)
    def __init__(out self, buf: MutPointer[BytesMut, MutUnsafeUntrackedOrigin]):
        self._buf = buf

    @inline(.always)
    def ensure_spare(mut self, min_spare: Int):
        _ = self._buf[].writable_spare_span(min_spare)

    @inline(.always)
    def unsafe_spare_ptr(
        mut self,
    ) -> MutPointer[Byte, MutUnsafeUntrackedOrigin]:
        return (
            self._buf[]
            .writable_spare_span(0)
            .unsafe_ptr()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )

    @inline(.always)
    def spare_cap(self) -> Int:
        return self._buf[].spare_capacity()

    @inline(.always)
    def unsafe_advance(mut self, n: Int):
        self._buf[].commit_written(n)


@inline(.always)
def write_mojn_to_bytes_mut[
    T: AnyType
](ref val: T, mut buf: BytesMut, initial_hint: Int = 0):
    """Serializes `val` as compact RFC 8259 JSON directly into `buf` via generic `[S: ByteBufferSink]` dispatch.
    """
    var sink = _BytesMutSink(
        Pointer(to=buf).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    )
    write_json_to_sink[T, _BytesMutSink](val, sink, initial_hint)


@inline(.always)
def write_mojn_pretty_to_bytes_mut[
    T: AnyType
](ref val: T, mut buf: BytesMut, indent: Int = 2, initial_hint: Int = 0):
    """Pretty-prints `val` as RFC 8259 JSON directly into `buf` via generic `[S: ByteBufferSink]` dispatch.
    """
    var sink = _BytesMutSink(
        Pointer(to=buf).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    )
    write_json_pretty_to_sink[T, _BytesMutSink](val, sink, indent, initial_hint)


@inline(.always)
def write_mojn_schema_to_bytes_mut[
    T: AnyType
](
    mut buf: BytesMut,
    max_depth: Int = DEFAULT_SCHEMA_MAX_DEPTH,
    ref_prefix: StringSpan = "#/$defs/",
    include_schema_uri: Bool = False,
) raises JsonError:
    """Emits an OpenAPI 3.1 / JSON Schema 2020-12 schema for `T` directly into `buf` via `ByteBufferSink`.
    """
    var sink = _BytesMutSink(
        Pointer(to=buf).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    )
    write_json_schema[T, _BytesMutSink](
        sink,
        max_depth=max_depth,
        ref_prefix=ref_prefix,
        include_schema_uri=include_schema_uri,
    )
