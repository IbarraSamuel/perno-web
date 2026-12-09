"""Request extractors (`FromRequestParts`, `FromRequest`), `RequestParts`, `PathParams`, `WebIo`, and `ShardStreamTracker`."""

from std.builtin.globals import global_constant
from std.builtin.rebind import downcast, rebind_var
from std.collections import Array, List, Span
from std.ffi import c_int
from std.memory import (
    Allocation,
    ImmOpaquePointer,
    ImmPointer,
    Layout,
    MaybeUninit,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
    forget_deinit,
)
from std.reflection import reflect
from std.sys import inlined_assembly

from perno.bytes import Bytes, BytesMut
from perno.core.duration import Duration
from perno.core.error import IoError
from perno.core.header import WorkerHandle
from perno.core.linear import BufLease
from perno.core.stop import StopSource, StopToken
from perno.core.traits import BufferRecycler, Receiver, Send, Sender
from perno.core.waker import WaitNode
from perno.io.traits import Io, IoSpawnEntryFn
from perno.mem.slab import SlabAllocator
from perno.proactor.traits import BlockingWorkFn, ProactorFileStat
from perno.sync.primitives import LocalNotify
from perno.sys.posix import stat_t
from perno.sys.socket import iovec, sockaddr_storage
from perno_http.body import Body
from perno_http.connection_info import ArcConnectionInfo
from perno_http.error import HttpError
from perno_http.extensions import Extensions
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.status import StatusCode
from perno_http.upgrade import UpgradedIo
from perno_http.uri import Uri
from perno_http.version import Version
from perno_web.error import IntoResponse, Rejection, WebError, WebErrorCode
from perno_web.response import WebLimitsConfig
from perno_web.scratch import ResponseScratchPool


# ===-----------------------------------------------------------------------===#
# Compile-Time Type Key Hashing (Collision-Free via reflect[T].name())
# ===-----------------------------------------------------------------------===#


def _type_fnv1a_64(s: StaticString) -> UInt64:
    var h: UInt64 = 14695981039346656037
    var b = s.as_bytes()
    for i in range(len(b)):
        h ^= UInt64(b[i])
        h *= 1099511628211
    return h


# ===-----------------------------------------------------------------------===#
# Strict RFC 3629 UTF-8 Validator
# ===-----------------------------------------------------------------------===#


def validate_utf8(data: Span[UInt8, _]) -> Bool:
    """Validates strict RFC 3629 UTF-8 (rejects overlongs, surrogates, >U+10FFFF).

    Uses a portable 16-byte SIMD ASCII fast-skip loop before scalar RFC 3629
    multibyte validation (zero private compiler intrinsics).
    """
    var n = len(data)
    var ptr = data.unsafe_ptr()
    var i = 0
    while i < n:
        while i + 16 <= n:
            var chunk = ptr.unsafe_offset(i).unsafe_load[width=16]()
            if (chunk & SIMD[DType.uint8, 16](0x80)).eq(0).reduce_and():
                i += 16
            else:
                break
        if i >= n:
            break
        var b0 = data[i]
        if b0 < 0x80:
            i += 1
            continue
        if b0 >= 0xC2 and b0 <= 0xDF:
            if i + 1 >= n:
                return False
            var b1 = data[i + 1]
            if (b1 & 0xC0) != 0x80:
                return False
            i += 2
            continue
        if b0 >= 0xE0 and b0 <= 0xEF:
            if i + 2 >= n:
                return False
            var b1 = data[i + 1]
            var b2 = data[i + 2]
            if (b1 & 0xC0) != 0x80 or (b2 & 0xC0) != 0x80:
                return False
            if b0 == 0xE0 and b1 < 0xA0:
                return False
            if b0 == 0xED and b1 > 0x9F:
                return False
            i += 3
            continue
        if b0 >= 0xF0 and b0 <= 0xF4:
            if i + 3 >= n:
                return False
            var b1 = data[i + 1]
            var b2 = data[i + 2]
            var b3 = data[i + 3]
            if (
                (b1 & 0xC0) != 0x80
                or (b2 & 0xC0) != 0x80
                or (b3 & 0xC0) != 0x80
            ):
                return False
            if b0 == 0xF0 and b1 < 0x90:
                return False
            if b0 == 0xF4 and b1 > 0x8F:
                return False
            i += 4
            continue
        return False
    return True


# ===-----------------------------------------------------------------------===#
# WebIo (Zero-Alloc Erased Io Bridge for Stored Route Handlers & M3 Streams)
# ===-----------------------------------------------------------------------===#


comptime _IoWorkerFn = def(
    MutOpaquePointer[MutUntrackedOrigin]
) thin -> MutPointer[WorkerHandle, MutUntrackedOrigin]
comptime _IoBoolFn = def(MutOpaquePointer[MutUntrackedOrigin]) thin -> Bool
comptime _IoU64Fn = def(MutOpaquePointer[MutUntrackedOrigin]) thin -> UInt64
comptime _IoSlabPtrFn = def(
    MutOpaquePointer[MutUntrackedOrigin]
) thin -> Optional[MutPointer[SlabAllocator[], MutUntrackedOrigin]]
comptime _IoSpawnRawFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    MutOpaquePointer[MutUntrackedOrigin],
    IoSpawnEntryFn,
    MutOpaquePointer[MutUntrackedOrigin],
    MutPointer[WaitNode, MutUntrackedOrigin],
) thin raises IoError -> None
comptime _IoSpawnRawStackFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    MutOpaquePointer[MutUntrackedOrigin],
    IoSpawnEntryFn,
    MutOpaquePointer[MutUntrackedOrigin],
    MutPointer[WaitNode, MutUntrackedOrigin],
    Int,
) thin raises IoError -> None
comptime _IoAwaitWaitNodeFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    MutPointer[WaitNode, MutUntrackedOrigin],
) thin raises IoError -> None
comptime _IoVoidErrFn = def(
    MutOpaquePointer[MutUntrackedOrigin]
) thin raises IoError -> None
comptime _IoSleepNsFn = def(
    MutOpaquePointer[MutUntrackedOrigin], UInt64
) thin raises IoError -> None
comptime _IoRecvFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    Int32,
    MutPointer[UInt8, MutUntrackedOrigin],
    Int,
) thin raises IoError -> Int
comptime _IoSendFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    Int32,
    ImmPointer[UInt8, ImmUntrackedOrigin],
    Int,
) thin raises IoError -> Int
comptime _IoRecvTimeoutFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    Int32,
    MutPointer[UInt8, MutUntrackedOrigin],
    Int,
    UInt64,
) thin raises IoError -> Int
comptime _IoSendTimeoutFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    Int32,
    ImmPointer[UInt8, ImmUntrackedOrigin],
    Int,
    UInt64,
) thin raises IoError -> Int
comptime _IoRecvStoppableFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    Int32,
    MutPointer[UInt8, MutUntrackedOrigin],
    Int,
    StopToken,
) thin raises IoError -> Int
comptime _IoSendStoppableFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    Int32,
    ImmPointer[UInt8, ImmUntrackedOrigin],
    Int,
    StopToken,
) thin raises IoError -> Int
comptime _IoWritevFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    Int32,
    ImmPointer[iovec, ImmUntrackedOrigin],
    Int,
) thin raises IoError -> Int
comptime _IoReadvFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    Int32,
    MutPointer[iovec, MutUntrackedOrigin],
    Int,
) thin raises IoError -> Int
comptime _IoCloseFn = def(
    MutOpaquePointer[MutUntrackedOrigin], Int32
) thin raises IoError -> None
comptime _IoFileOpenFn = def(
    MutOpaquePointer[MutUntrackedOrigin], String, c_int, c_int
) thin raises IoError -> Int32
comptime _IoFileReadFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    Int32,
    MutPointer[UInt8, MutUntrackedOrigin],
    Int,
    Int64,
) thin raises IoError -> Int
comptime _IoFileWriteFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    Int32,
    ImmPointer[UInt8, ImmUntrackedOrigin],
    Int,
    Int64,
) thin raises IoError -> Int
comptime _IoFsyncFn = def(
    MutOpaquePointer[MutUntrackedOrigin], Int32, Bool
) thin raises IoError -> None
comptime _IoStatxFn = def(
    MutOpaquePointer[MutUntrackedOrigin], String, Bool
) thin raises IoError -> ProactorFileStat
comptime _IoReadDirFn = def(
    MutOpaquePointer[MutUntrackedOrigin], String
) thin raises IoError -> List[String]
comptime _IoRecycleBufFn = def(
    MutOpaquePointer[MutUntrackedOrigin], UInt16, UInt16, UInt32
) thin -> None
comptime _IoSpawnWebTaskFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    MutOpaquePointer[MutUntrackedOrigin],
    def(mut WebIo, MutOpaquePointer[MutUntrackedOrigin]) thin -> None,
    MutOpaquePointer[MutUntrackedOrigin],
    MutPointer[WaitNode, MutUntrackedOrigin],
    Int,
) thin raises IoError -> None


@fieldwise_init
struct _WebIoOps(Copyable, Movable, TrivialRegisterPassable):
    var worker_fn: _IoWorkerFn
    var supports_concurrency_fn: _IoBoolFn
    var is_simulated_fn: _IoBoolFn
    var now_ns_fn: _IoU64Fn
    var shard_slab_ptr_fn: _IoSlabPtrFn
    var spawn_raw_fn: _IoSpawnRawFn
    var spawn_raw_stack_fn: _IoSpawnRawStackFn
    var await_wait_node_fn: _IoAwaitWaitNodeFn
    var yield_fn: _IoVoidErrFn
    var sleep_ns_fn: _IoSleepNsFn
    var recv_fn: _IoRecvFn
    var send_fn: _IoSendFn
    var recv_timeout_fn: _IoRecvTimeoutFn
    var send_timeout_fn: _IoSendTimeoutFn
    var recv_stoppable_fn: _IoRecvStoppableFn
    var send_stoppable_fn: _IoSendStoppableFn
    var writev_fn: _IoWritevFn
    var readv_fn: _IoReadvFn
    var close_fn: _IoCloseFn
    var file_open_fn: _IoFileOpenFn
    var openat_fn: _IoFileOpenFn
    var file_read_fn: _IoFileReadFn
    var file_write_fn: _IoFileWriteFn
    var fsync_fn: _IoFsyncFn
    var statx_fn: _IoStatxFn
    var read_dir_fn: _IoReadDirFn
    var recycle_buf_fn: _IoRecycleBufFn
    var spawn_web_task_fn: _IoSpawnWebTaskFn


def _wio_worker[
    I: Io
](p: MutOpaquePointer[MutUntrackedOrigin]) -> MutPointer[
    WorkerHandle, MutUntrackedOrigin
]:
    return Pointer(to=p.unsafe_bitcast[I]()[].worker()).unsafe_origin_cast[
        MutUntrackedOrigin
    ]()


def _wio_supports_concurrency[
    I: Io
](p: MutOpaquePointer[MutUntrackedOrigin]) -> Bool:
    return p.unsafe_bitcast[I]()[].supports_concurrency()


def _wio_is_simulated[I: Io](p: MutOpaquePointer[MutUntrackedOrigin]) -> Bool:
    return p.unsafe_bitcast[I]()[].io_is_simulated()


def _wio_now_ns[I: Io](p: MutOpaquePointer[MutUntrackedOrigin]) -> UInt64:
    return p.unsafe_bitcast[I]()[].io_now_ns()


def _wio_shard_slab_ptr[
    I: Io
](p: MutOpaquePointer[MutUntrackedOrigin]) -> Optional[
    MutPointer[SlabAllocator[], MutUntrackedOrigin]
]:
    return p.unsafe_bitcast[I]()[].io_shard_slab_ptr()


struct _WebSpawnRawBox(Deinitable, Movable):
    var ops: ImmPointer[_WebIoOps, ImmStaticOrigin]
    var entry: IoSpawnEntryFn
    var user_arg: MutOpaquePointer[MutUntrackedOrigin]

    def __init__(
        out self,
        ops: ImmPointer[_WebIoOps, ImmStaticOrigin],
        entry: IoSpawnEntryFn,
        user_arg: MutOpaquePointer[MutUntrackedOrigin],
    ):
        self.ops = ops
        self.entry = entry
        self.user_arg = user_arg


def _web_spawn_raw_child_trampoline(
    io_opaque: MutOpaquePointer[MutUntrackedOrigin],
    box_opaque: MutOpaquePointer[MutUntrackedOrigin],
):
    var box_ptr = box_opaque.unsafe_bitcast[_WebSpawnRawBox]()
    var child_wio = WebIo(io_opaque, box_ptr[].ops)
    var entry = box_ptr[].entry
    var uarg = box_ptr[].user_arg
    _ = box_ptr.unsafe_take_pointee()
    dealloc(
        Allocation[_WebSpawnRawBox](
            unsafe_owned_ptr=box_ptr,
            layout=Layout[_WebSpawnRawBox].single(),
        )
    )
    var wio_opaque = (
        Pointer(to=child_wio)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUntrackedOrigin]()
    )
    inlined_assembly[
        "", NoneType, constraints="r,~{memory}", has_side_effect=True
    ](wio_opaque)
    entry(wio_opaque, uarg)
    inlined_assembly[
        "", NoneType, constraints="r,~{memory}", has_side_effect=True
    ](wio_opaque)
    _ = child_wio^


def _wio_spawn_raw[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    ops_opaque: MutOpaquePointer[MutUntrackedOrigin],
    entry: IoSpawnEntryFn,
    arg: MutOpaquePointer[MutUntrackedOrigin],
    done_node: MutPointer[WaitNode, MutUntrackedOrigin],
) raises IoError:
    var ops_ptr = (
        ops_opaque.unsafe_bitcast[_WebIoOps]()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmStaticOrigin]()
    )
    var box_alloc = alloc(Layout[_WebSpawnRawBox].single())
    var box_ptr = box_alloc^.unsafe_leak()
    box_ptr.unsafe_write(_WebSpawnRawBox(ops_ptr, entry, arg))
    var raw_box = box_ptr.unsafe_bitcast[NoneType]()
    try:
        p.unsafe_bitcast[I]()[].io_spawn_raw(
            _web_spawn_raw_child_trampoline, raw_box, done_node
        )
    except err:
        _ = box_ptr.unsafe_take_pointee()
        dealloc(
            Allocation[_WebSpawnRawBox](
                unsafe_owned_ptr=box_ptr,
                layout=Layout[_WebSpawnRawBox].single(),
            )
        )
        raise err


def _wio_spawn_raw_stack[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    ops_opaque: MutOpaquePointer[MutUntrackedOrigin],
    entry: IoSpawnEntryFn,
    arg: MutOpaquePointer[MutUntrackedOrigin],
    done_node: MutPointer[WaitNode, MutUntrackedOrigin],
    stack_bytes: Int,
) raises IoError:
    var ops_ptr = (
        ops_opaque.unsafe_bitcast[_WebIoOps]()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmStaticOrigin]()
    )
    var box_alloc = alloc(Layout[_WebSpawnRawBox].single())
    var box_ptr = box_alloc^.unsafe_leak()
    box_ptr.unsafe_write(_WebSpawnRawBox(ops_ptr, entry, arg))
    var raw_box = box_ptr.unsafe_bitcast[NoneType]()
    try:
        p.unsafe_bitcast[I]()[].io_spawn_raw_with_stack(
            _web_spawn_raw_child_trampoline, raw_box, done_node, stack_bytes
        )
    except err:
        _ = box_ptr.unsafe_take_pointee()
        dealloc(
            Allocation[_WebSpawnRawBox](
                unsafe_owned_ptr=box_ptr,
                layout=Layout[_WebSpawnRawBox].single(),
            )
        )
        raise err


def _wio_await_wait_node[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    node: MutPointer[WaitNode, MutUntrackedOrigin],
) raises IoError:
    p.unsafe_bitcast[I]()[].io_await_wait_node(node)


def _wio_yield[I: Io](p: MutOpaquePointer[MutUntrackedOrigin]) raises IoError:
    p.unsafe_bitcast[I]()[].io_yield()


def _wio_sleep_ns[
    I: Io
](p: MutOpaquePointer[MutUntrackedOrigin], ns: UInt64) raises IoError:
    p.unsafe_bitcast[I]()[].io_sleep_ns(ns)


def _wio_recv[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    fd: Int32,
    buf: MutPointer[UInt8, MutUntrackedOrigin],
    length: Int,
) raises IoError -> Int:
    return p.unsafe_bitcast[I]()[].io_recv(fd, buf, length)


def _wio_send[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    fd: Int32,
    buf: ImmPointer[UInt8, ImmUntrackedOrigin],
    length: Int,
) raises IoError -> Int:
    return p.unsafe_bitcast[I]()[].io_send(fd, buf, length)


def _wio_recv_timeout[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    fd: Int32,
    buf: MutPointer[UInt8, MutUntrackedOrigin],
    length: Int,
    timeout_ns: UInt64,
) raises IoError -> Int:
    return p.unsafe_bitcast[I]()[].io_recv_timeout(fd, buf, length, timeout_ns)


def _wio_send_timeout[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    fd: Int32,
    buf: ImmPointer[UInt8, ImmUntrackedOrigin],
    length: Int,
    timeout_ns: UInt64,
) raises IoError -> Int:
    return p.unsafe_bitcast[I]()[].io_send_timeout(fd, buf, length, timeout_ns)


def _wio_recv_stoppable[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    fd: Int32,
    buf: MutPointer[UInt8, MutUntrackedOrigin],
    length: Int,
    stop_token: StopToken,
) raises IoError -> Int:
    return p.unsafe_bitcast[I]()[].io_recv_stoppable(
        fd, buf, length, stop_token
    )


def _wio_send_stoppable[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    fd: Int32,
    buf: ImmPointer[UInt8, ImmUntrackedOrigin],
    length: Int,
    stop_token: StopToken,
) raises IoError -> Int:
    return p.unsafe_bitcast[I]()[].io_send_stoppable(
        fd, buf, length, stop_token
    )


def _wio_writev[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    fd: Int32,
    iov: ImmPointer[iovec, ImmUntrackedOrigin],
    iovcnt: Int,
) raises IoError -> Int:
    return p.unsafe_bitcast[I]()[].io_writev(fd, iov, iovcnt)


def _wio_readv[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    fd: Int32,
    iov: MutPointer[iovec, MutUntrackedOrigin],
    iovcnt: Int,
) raises IoError -> Int:
    return p.unsafe_bitcast[I]()[].io_readv(fd, iov, iovcnt)


def _wio_close[
    I: Io
](p: MutOpaquePointer[MutUntrackedOrigin], fd: Int32) raises IoError:
    p.unsafe_bitcast[I]()[].io_close(fd)


def _wio_file_open[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    path: String,
    flags: c_int,
    mode: c_int,
) raises IoError -> Int32:
    return p.unsafe_bitcast[I]()[].io_file_open(path, flags, mode)


def _wio_openat[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    path: String,
    flags: c_int,
    mode: c_int,
) raises IoError -> Int32:
    return p.unsafe_bitcast[I]()[].io_openat(path, flags, mode)


def _wio_file_read[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    fd: Int32,
    buf: MutPointer[UInt8, MutUntrackedOrigin],
    length: Int,
    offset: Int64,
) raises IoError -> Int:
    return p.unsafe_bitcast[I]()[].io_file_read(fd, buf, length, offset)


def _wio_file_write[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    fd: Int32,
    buf: ImmPointer[UInt8, ImmUntrackedOrigin],
    length: Int,
    offset: Int64,
) raises IoError -> Int:
    return p.unsafe_bitcast[I]()[].io_file_write(fd, buf, length, offset)


def _wio_fsync[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin], fd: Int32, full_sync: Bool
) raises IoError:
    p.unsafe_bitcast[I]()[].io_fsync(fd, full_sync)


def _wio_statx[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin], path: String, follow_symlinks: Bool
) raises IoError -> ProactorFileStat:
    return p.unsafe_bitcast[I]()[].io_statx(path, follow_symlinks)


def _wio_read_dir[
    I: Io
](p: MutOpaquePointer[MutUntrackedOrigin], path: String) raises IoError -> List[
    String
]:
    return p.unsafe_bitcast[I]()[].io_read_dir(path)


def _wio_recycle_buf[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    bgid: UInt16,
    bid: UInt16,
    flags: UInt32,
):
    p.unsafe_bitcast[I]()[].io_recycle_buf(bgid, bid, flags)


struct _WebSpawnTaskBox(Deinitable, Movable):
    var ops: ImmPointer[_WebIoOps, ImmStaticOrigin]
    var fn_ptr: def(
        mut WebIo, MutOpaquePointer[MutUntrackedOrigin]
    ) thin -> None
    var user_arg: MutOpaquePointer[MutUntrackedOrigin]

    def __init__(
        out self,
        ops: ImmPointer[_WebIoOps, ImmStaticOrigin],
        fn_ptr: def(
            mut WebIo, MutOpaquePointer[MutUntrackedOrigin]
        ) thin -> None,
        user_arg: MutOpaquePointer[MutUntrackedOrigin],
    ):
        self.ops = ops
        self.fn_ptr = fn_ptr
        self.user_arg = user_arg


def _web_spawn_child_trampoline(
    io_opaque: MutOpaquePointer[MutUntrackedOrigin],
    box_opaque: MutOpaquePointer[MutUntrackedOrigin],
):
    var box_ptr = box_opaque.unsafe_bitcast[_WebSpawnTaskBox]()
    var child_wio = WebIo(io_opaque, box_ptr[].ops)
    var f = box_ptr[].fn_ptr
    var uarg = box_ptr[].user_arg
    _ = box_ptr.unsafe_take_pointee()
    dealloc(
        Allocation[_WebSpawnTaskBox](
            unsafe_owned_ptr=box_ptr,
            layout=Layout[_WebSpawnTaskBox].single(),
        )
    )
    f(child_wio, uarg)


def _wio_spawn_web_task[
    I: Io
](
    p: MutOpaquePointer[MutUntrackedOrigin],
    ops_opaque: MutOpaquePointer[MutUntrackedOrigin],
    fn_ptr: def(mut WebIo, MutOpaquePointer[MutUntrackedOrigin]) thin -> None,
    user_arg: MutOpaquePointer[MutUntrackedOrigin],
    done_node: MutPointer[WaitNode, MutUntrackedOrigin],
    stack_bytes: Int,
) raises IoError:
    var ops_ptr = (
        ops_opaque.unsafe_bitcast[_WebIoOps]()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmStaticOrigin]()
    )
    var box_alloc = alloc(Layout[_WebSpawnTaskBox].single())
    var box_ptr = box_alloc^.unsafe_leak()
    box_ptr.unsafe_write(_WebSpawnTaskBox(ops_ptr, fn_ptr, user_arg))
    var raw_box = box_ptr.unsafe_bitcast[NoneType]()
    try:
        if stack_bytes <= 0:
            p.unsafe_bitcast[I]()[].io_spawn_raw(
                _web_spawn_child_trampoline, raw_box, done_node
            )
        else:
            p.unsafe_bitcast[I]()[].io_spawn_raw_with_stack(
                _web_spawn_child_trampoline, raw_box, done_node, stack_bytes
            )
    except err:
        _ = box_ptr.unsafe_take_pointee()
        dealloc(
            Allocation[_WebSpawnTaskBox](
                unsafe_owned_ptr=box_ptr,
                layout=Layout[_WebSpawnTaskBox].single(),
            )
        )
        raise err


def _make_web_io_ops[I: Io]() -> _WebIoOps:
    return _WebIoOps(
        worker_fn=_wio_worker[I],
        supports_concurrency_fn=_wio_supports_concurrency[I],
        is_simulated_fn=_wio_is_simulated[I],
        now_ns_fn=_wio_now_ns[I],
        shard_slab_ptr_fn=_wio_shard_slab_ptr[I],
        spawn_raw_fn=_wio_spawn_raw[I],
        spawn_raw_stack_fn=_wio_spawn_raw_stack[I],
        await_wait_node_fn=_wio_await_wait_node[I],
        yield_fn=_wio_yield[I],
        sleep_ns_fn=_wio_sleep_ns[I],
        recv_fn=_wio_recv[I],
        send_fn=_wio_send[I],
        recv_timeout_fn=_wio_recv_timeout[I],
        send_timeout_fn=_wio_send_timeout[I],
        recv_stoppable_fn=_wio_recv_stoppable[I],
        send_stoppable_fn=_wio_send_stoppable[I],
        writev_fn=_wio_writev[I],
        readv_fn=_wio_readv[I],
        close_fn=_wio_close[I],
        file_open_fn=_wio_file_open[I],
        openat_fn=_wio_openat[I],
        file_read_fn=_wio_file_read[I],
        file_write_fn=_wio_file_write[I],
        fsync_fn=_wio_fsync[I],
        statx_fn=_wio_statx[I],
        read_dir_fn=_wio_read_dir[I],
        recycle_buf_fn=_wio_recycle_buf[I],
        spawn_web_task_fn=_wio_spawn_web_task[I],
    )


struct _WebWaitState[V: Movable, E: Movable & Deinitable](not Movable):
    var wait_node: WaitNode
    var value: MaybeUninit[Self.V]
    var err: MaybeUninit[Self.E]
    var has_value: Bool
    var has_err: Bool
    var stopped: Bool

    def __init__(out self):
        self.wait_node = WaitNode()
        self.value = MaybeUninit[Self.V]()
        self.err = MaybeUninit[Self.E]()
        self.has_value = False
        self.has_err = False
        self.stopped = False

    def take_or_raise(mut self) raises IoError -> Self.V:
        if self.has_err:
            self.has_err = False
            var err_val = self.err.unsafe_ptr().unsafe_take_pointee()
            comptime if Self.E == IoError:
                var io_err = (
                    Pointer(to=err_val)
                    .unsafe_bitcast[IoError]()
                    .unsafe_take_pointee()
                )
                forget_deinit(err_val^)
                raise io_err
            else:
                raise IoError.IO
        if self.stopped:
            raise IoError.STOPPED
        self.has_value = False
        return self.value.unsafe_ptr().unsafe_take_pointee()

    def __deinit__(deinit self):
        if self.has_value:
            comptime if conforms_to(Self.V, Deinitable):
                self.value.unsafe_ptr().unsafe_bitcast[
                    downcast[Self.V, Deinitable]
                ]().unsafe_deinit_pointee()
        if self.has_err:
            self.err.unsafe_ptr().unsafe_deinit_pointee()
        forget_deinit(self.value^)
        forget_deinit(self.err^)


struct _WebWaitReceiver[V: Movable, E: Movable & Deinitable](Receiver):
    var state: MutPointer[_WebWaitState[Self.V, Self.E], MutUntrackedOrigin]

    def __init__(
        out self,
        state: MutPointer[_WebWaitState[Self.V, Self.E], MutUntrackedOrigin],
    ):
        self.state = state

    def set_value[
        T: Movable
    ](deinit self, mut worker: WorkerHandle, var value: T):
        comptime if Self.V == NoneType and T == type_of(None):
            forget_deinit(value^)
            self.state[].value.unsafe_ptr().unsafe_write(
                rebind_var[Self.V](NoneType())
            )
        else:
            comptime assert T == Self.V, "WebWaitReceiver value type mismatch"
            self.state[].value.unsafe_ptr().unsafe_write(
                rebind_var[Self.V](value^)
            )
        self.state[].has_value = True
        self.state[].wait_node.notify_done(worker, Int64(0), Int32(0))

    def set_error[
        ErrT: Movable & Deinitable
    ](deinit self, mut worker: WorkerHandle, var err: ErrT):
        comptime assert ErrT == Self.E, "WebWaitReceiver error type mismatch"
        self.state[].err.unsafe_ptr().unsafe_write(rebind_var[Self.E](err^))
        self.state[].has_err = True
        self.state[].wait_node.notify_done(worker, Int64(0), Int32(-1))

    def set_stopped(deinit self, mut worker: WorkerHandle):
        self.state[].stopped = True
        self.state[].wait_node.notify_done(
            worker, Int64(0), IoError.STOPPED.code
        )


struct WebIo(BufferRecycler, Copyable, Io, Movable):
    """Compact (24 B) zero-alloc `Io` wrapper passed to stored route handlers and M3 streams.
    """

    var _io_ptr: MutOpaquePointer[MutUntrackedOrigin]
    var _ops: ImmPointer[_WebIoOps, ImmStaticOrigin]
    var _dispatch_ctx: Optional[MutOpaquePointer[MutUntrackedOrigin]]

    @doc_hidden
    @inline(.always)
    def __init__(
        out self,
        io_ptr: MutOpaquePointer[MutUntrackedOrigin],
        ops: ImmPointer[_WebIoOps, ImmStaticOrigin],
        dispatch_ctx: Optional[MutOpaquePointer[MutUntrackedOrigin]] = None,
    ):
        self._io_ptr = io_ptr
        self._ops = ops
        self._dispatch_ctx = dispatch_ctx

    @staticmethod
    @inline(.always)
    def from_io[I: Io](mut io: I) -> Self:
        comptime if I == WebIo:
            return rebind[WebIo](io).copy()
        comptime static_ops = _make_web_io_ops[I]()
        return Self(
            Pointer(to=io)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=global_constant[static_ops]()),
        )

    @inline(.always)
    def worker[origin: MutOrigin](ref[origin] self) -> ref[origin] WorkerHandle:
        return (
            self._ops[].worker_fn(self._io_ptr).unsafe_origin_cast[origin]()[]
        )

    @inline(.always)
    def supports_concurrency(self) -> Bool:
        return self._ops[].supports_concurrency_fn(self._io_ptr)

    @inline(.always)
    def io_is_simulated(self) -> Bool:
        return self._ops[].is_simulated_fn(self._io_ptr)

    @inline(.always)
    def io_now_ns(mut self) -> UInt64:
        return self._ops[].now_ns_fn(self._io_ptr)

    @inline(.always)
    def io_shard_slab_ptr(
        mut self,
    ) -> Optional[MutPointer[SlabAllocator[], MutUntrackedOrigin]]:
        return self._ops[].shard_slab_ptr_fn(self._io_ptr)

    def async_op[S: Sender](mut self, var sender: S) raises IoError -> S.Value:
        var state = _WebWaitState[S.Value, S.Error]()
        var state_ptr = Pointer(to=state).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        var wn_ptr = Pointer(to=state.wait_node).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        var op = sender^.connect(_WebWaitReceiver[S.Value, S.Error](state_ptr))
        op.start(self.worker())
        self.io_await_wait_node(wn_ptr)
        var res = state.take_or_raise()
        deinit(op^)
        deinit(state^)
        return res^

    def async_run[F: def(mut Self) -> None](mut self, var f: F):
        f(self)

    def async_run[
        F: def(mut Self) raises IoError -> None
    ](mut self, var f: F) raises IoError:
        f(self)

    def concurrent[F: def(mut Self) -> None](mut self, var f: F) raises IoError:
        f(self)

    def concurrent[
        F: def(mut Self) raises IoError -> None
    ](mut self, var f: F) raises IoError:
        f(self)

    def io_spawn_raw(
        mut self,
        entry: IoSpawnEntryFn,
        arg: MutOpaquePointer[MutUntrackedOrigin],
        done_node: MutPointer[WaitNode, MutUntrackedOrigin],
    ) raises IoError:
        var ops_ptr = (
            self._ops.unsafe_mut_cast[True]()
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin]()
        )
        self._ops[].spawn_raw_fn(self._io_ptr, ops_ptr, entry, arg, done_node)

    def io_spawn_raw_with_stack(
        mut self,
        entry: IoSpawnEntryFn,
        arg: MutOpaquePointer[MutUntrackedOrigin],
        done_node: MutPointer[WaitNode, MutUntrackedOrigin],
        usable_stack_bytes: Int,
    ) raises IoError:
        var ops_ptr = (
            self._ops.unsafe_mut_cast[True]()
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin]()
        )
        self._ops[].spawn_raw_stack_fn(
            self._io_ptr, ops_ptr, entry, arg, done_node, usable_stack_bytes
        )

    def spawn_web_task(
        mut self,
        fn_ptr: def(
            mut WebIo, MutOpaquePointer[MutUntrackedOrigin]
        ) thin -> None,
        user_arg: MutOpaquePointer[MutUntrackedOrigin],
        done_node: MutPointer[WaitNode, MutUntrackedOrigin],
        usable_stack_bytes: Int = 0,
    ) raises IoError:
        """Spawns a fiber task receiving a valid child `WebIo` bound to the spawned fiber's `Io`.
        """
        var ops_ptr = (
            self._ops.unsafe_mut_cast[True]()
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin]()
        )
        self._ops[].spawn_web_task_fn(
            self._io_ptr,
            ops_ptr,
            fn_ptr,
            user_arg,
            done_node,
            usable_stack_bytes,
        )

    def io_await_wait_node(
        mut self, node: MutPointer[WaitNode, MutUntrackedOrigin]
    ) raises IoError:
        self._ops[].await_wait_node_fn(self._io_ptr, node)

    def io_yield(mut self) raises IoError:
        self._ops[].yield_fn(self._io_ptr)

    def io_accept(mut self, listen_fd: Int32) raises IoError -> Int32:
        _ = listen_fd
        raise IoError.NOT_SUPPORTED

    def io_connect(
        mut self,
        fd: Int32,
        addr_ptr: ImmOpaquePointer[_],
        addr_len: UInt32,
    ) raises IoError:
        _ = fd
        _ = addr_ptr
        _ = addr_len
        raise IoError.NOT_SUPPORTED

    def io_recv(
        mut self,
        fd: Int32,
        buf: MutPointer[UInt8, MutUntrackedOrigin],
        length: Int,
    ) raises IoError -> Int:
        return self._ops[].recv_fn(self._io_ptr, fd, buf, length)

    def io_recv_buffered(
        mut self, fd: Int32, bgid: UInt16
    ) raises IoError -> BufLease:
        _ = fd
        _ = bgid
        raise IoError.NOT_SUPPORTED

    def io_send(
        mut self,
        fd: Int32,
        buf: ImmPointer[UInt8, _],
        length: Int,
    ) raises IoError -> Int:
        return self._ops[].send_fn(
            self._io_ptr,
            fd,
            buf.unsafe_origin_cast[ImmUntrackedOrigin](),
            length,
        )

    def io_recv_timeout(
        mut self,
        fd: Int32,
        buf: MutPointer[UInt8, MutUntrackedOrigin],
        length: Int,
        timeout_ns: UInt64,
    ) raises IoError -> Int:
        return self._ops[].recv_timeout_fn(
            self._io_ptr, fd, buf, length, timeout_ns
        )

    def io_send_timeout(
        mut self,
        fd: Int32,
        buf: ImmPointer[UInt8, _],
        length: Int,
        timeout_ns: UInt64,
    ) raises IoError -> Int:
        return self._ops[].send_timeout_fn(
            self._io_ptr,
            fd,
            buf.unsafe_origin_cast[ImmUntrackedOrigin](),
            length,
            timeout_ns,
        )

    def io_recv_stoppable(
        mut self,
        fd: Int32,
        buf: MutPointer[UInt8, MutUntrackedOrigin],
        length: Int,
        stop_token: StopToken,
    ) raises IoError -> Int:
        return self._ops[].recv_stoppable_fn(
            self._io_ptr, fd, buf, length, stop_token
        )

    def io_send_stoppable(
        mut self,
        fd: Int32,
        buf: ImmPointer[UInt8, _],
        length: Int,
        stop_token: StopToken,
    ) raises IoError -> Int:
        return self._ops[].send_stoppable_fn(
            self._io_ptr,
            fd,
            buf.unsafe_origin_cast[ImmUntrackedOrigin](),
            length,
            stop_token,
        )

    def io_writev(
        mut self,
        fd: Int32,
        iov: ImmPointer[iovec, ImmUntrackedOrigin],
        iovcnt: Int,
    ) raises IoError -> Int:
        return self._ops[].writev_fn(self._io_ptr, fd, iov, iovcnt)

    def io_readv(
        mut self,
        fd: Int32,
        iov: MutPointer[iovec, MutUntrackedOrigin],
        iovcnt: Int,
    ) raises IoError -> Int:
        return self._ops[].readv_fn(self._io_ptr, fd, iov, iovcnt)

    def io_recycle_buf(mut self, bgid: UInt16, bid: UInt16, flags: UInt32):
        self._ops[].recycle_buf_fn(self._io_ptr, bgid, bid, flags)

    def recycle_buf(mut self, bgid: UInt16, bid: UInt16, flags: UInt32):
        self._ops[].recycle_buf_fn(self._io_ptr, bgid, bid, flags)

    def io_file_open(
        mut self, path: String, flags: c_int, mode: c_int = 0o644
    ) raises IoError -> Int32:
        return self._ops[].file_open_fn(self._io_ptr, path, flags, mode)

    def io_openat(
        mut self, path: String, flags: c_int, mode: c_int = 0o644
    ) raises IoError -> Int32:
        return self._ops[].openat_fn(self._io_ptr, path, flags, mode)

    def io_file_read(
        mut self,
        fd: Int32,
        buf: MutPointer[UInt8, MutUntrackedOrigin],
        length: Int,
        offset: Int64,
    ) raises IoError -> Int:
        return self._ops[].file_read_fn(self._io_ptr, fd, buf, length, offset)

    def io_file_write(
        mut self,
        fd: Int32,
        buf: ImmPointer[UInt8, _],
        length: Int,
        offset: Int64,
    ) raises IoError -> Int:
        return self._ops[].file_write_fn(
            self._io_ptr,
            fd,
            buf.unsafe_origin_cast[ImmUntrackedOrigin](),
            length,
            offset,
        )

    def io_fsync(mut self, fd: Int32, full_sync: Bool) raises IoError:
        self._ops[].fsync_fn(self._io_ptr, fd, full_sync)

    def io_close(mut self, fd: Int32) raises IoError:
        self._ops[].close_fn(self._io_ptr, fd)

    def io_statx(
        mut self, path: String, follow_symlinks: Bool = True
    ) raises IoError -> ProactorFileStat:
        return self._ops[].statx_fn(self._io_ptr, path, follow_symlinks)

    def io_read_dir(mut self, path: String) raises IoError -> List[String]:
        return self._ops[].read_dir_fn(self._io_ptr, path)

    def io_sleep_ns(mut self, delay_ns: UInt64) raises IoError:
        self._ops[].sleep_ns_fn(self._io_ptr, delay_ns)


# ===-----------------------------------------------------------------------===#
# ShardStreamTracker & WebUpgradePayload (Hooks for M3 SSE, ServeDir, WS)
# ===-----------------------------------------------------------------------===#


struct _ShardStreamTrackerInner(Defaultable, Deinitable, not Movable):
    var refcount: Int
    var active_producers: Int
    var shutdown_stop: StopSource
    var done_notify: LocalNotify

    def __init__(out self):
        self.refcount = 1
        self.active_producers = 0
        self.shutdown_stop = StopSource()
        self.done_notify = LocalNotify()


struct ShardStreamTracker(Copyable, Defaultable, Deinitable, Movable):
    """Ref-counted shard-local (`!Send`) active `BodyStream` producer tracker & cancellation gate.
    """

    var _ptr: Optional[MutPointer[_ShardStreamTrackerInner, MutUntrackedOrigin]]

    def __init__(out self):
        var a = alloc(Layout[_ShardStreamTrackerInner].single())
        var p = a^.unsafe_leak()

        def _mk_inner() -> _ShardStreamTrackerInner:
            return _ShardStreamTrackerInner()

        p.unsafe_write(init_with=_mk_inner)
        self._ptr = Optional(p)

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
                p.unsafe_deinit_pointee()
                dealloc(
                    Allocation[_ShardStreamTrackerInner](
                        unsafe_owned_ptr=p,
                        layout=Layout[_ShardStreamTrackerInner].single(),
                    )
                )

    @inline(.always)
    def strong_count(self) -> Int:
        if case .some(p) = self._ptr:
            return p[].refcount
        return 0

    @inline(.always)
    def active_count(self) -> Int:
        if case .some(p) = self._ptr:
            return p[].active_producers
        return 0

    @inline(.always)
    def stop_token(mut self) -> StopToken:
        return self._ptr.unsafe_value()[].shutdown_stop.token()

    @inline(.always)
    def begin_producer(mut self):
        self._ptr.unsafe_value()[].active_producers += 1

    @inline(.always)
    def end_producer(mut self):
        ref inner = self._ptr.unsafe_value()[]
        if inner.active_producers > 0:
            inner.active_producers -= 1
        if inner.active_producers == 0:
            inner.done_notify.notify_all()

    def request_shutdown(mut self, mut worker: WorkerHandle):
        _ = self._ptr.unsafe_value()[].shutdown_stop.request_stop(worker)

    def wait_all[I: Io](mut self, mut io: I):
        self.request_shutdown(io.worker())
        ref inner = self._ptr.unsafe_value()[]
        while inner.active_producers > 0:
            try:
                io.async_op(inner.done_notify.notified())
            except:
                break


comptime WebUpgradeRunFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    mut WebIo,
    var UpgradedIo,
    var Request,
    var Response,
    StopToken,
) thin raises -> None

comptime WebUpgradeDropFn = def(
    MutOpaquePointer[MutUntrackedOrigin]
) thin -> None


struct WebUpgradePayload(Deinitable, Movable, Send):
    """`Send + Deinitable` upgrade handoff stored in `resp.extensions` for `WebUpgradeHandler`.
    """

    var ctx: MutOpaquePointer[MutUntrackedOrigin]
    var run_fn: WebUpgradeRunFn
    var drop_fn: Optional[WebUpgradeDropFn]

    def __init__(
        out self,
        ctx: MutOpaquePointer[MutUntrackedOrigin],
        run_fn: WebUpgradeRunFn,
        drop_fn: Optional[WebUpgradeDropFn] = None,
    ):
        self.ctx = ctx
        self.run_fn = run_fn
        self.drop_fn = drop_fn

    def __init__(out self, *, deinit move: Self):
        self.ctx = move.ctx
        self.run_fn = move.run_fn
        self.drop_fn = move.drop_fn

    def __deinit__(deinit self):
        if case .some(df) = self.drop_fn:
            df(self.ctx)

    def invoke[
        I: Io
    ](
        deinit self,
        mut io: I,
        var upgraded: UpgradedIo,
        var req: Request,
        var resp: Response,
        stop_token: StopToken,
    ) raises:
        var c = self.ctx
        var f = self.run_fn
        var wio = WebIo.from_io(io)
        f(c, wio, upgraded^, req^, resp^, stop_token)


# ===-----------------------------------------------------------------------===#
# PathParams (8 Inline Slots -> Zero Heap Allocs for <= 8 Params)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct PathParamSlot(
    Copyable, Defaultable, Movable, Send, TrivialRegisterPassable
):
    """Inline path parameter slice `(name, start, length)` into `req.uri.path()`.
    """

    var name: StaticString
    var start: Int32
    var length: Int32

    @inline(.always)
    def __init__(out self):
        self.name = ""
        self.start = 0
        self.length = 0


struct PathParams(Copyable, Defaultable, Deinitable, Movable, Send, Sized):
    """Path parameter bag storing up to 8 parameters inline with zero heap allocations.
    """

    comptime INLINE_CAP: Int = 8

    var _inline: Array[PathParamSlot, Self.INLINE_CAP]
    var _inline_len: Int
    var _overflow: List[PathParamSlot]

    @inline(.always)
    def __init__(out self):
        self._inline = Array[PathParamSlot, Self.INLINE_CAP](
            fill=PathParamSlot()
        )
        self._inline_len = 0
        self._overflow = List[PathParamSlot]()

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self._inline = copy._inline.copy()
        self._inline_len = copy._inline_len
        self._overflow = copy._overflow.copy()

    @inline(.always)
    def __len__(self) -> Int:
        return self._inline_len + len(self._overflow)

    @inline(.always)
    def is_empty(self) -> Bool:
        return self._inline_len == 0

    @inline(.always)
    def clear(mut self):
        self._inline_len = 0
        self._overflow.clear()

    @inline(.always)
    def push(mut self, name: StaticString, start: Int32, length: Int32):
        var slot = PathParamSlot(name, start, length)
        if self._inline_len < Self.INLINE_CAP:
            self._inline[self._inline_len] = slot
            self._inline_len += 1
        else:
            self._overflow.append(slot)

    @inline(.always)
    def slot_at(self, idx: Int) -> PathParamSlot:
        if idx < self._inline_len:
            return self._inline[idx]
        return self._overflow[idx - self._inline_len]

    def get_slot(self, name: StringSpan) -> Optional[PathParamSlot]:
        var nb = name.as_bytes()
        for i in range(self._inline_len):
            if self._inline[i].name.as_bytes() == nb:
                return Optional(self._inline[i])
        for i in range(len(self._overflow)):
            if self._overflow[i].name.as_bytes() == nb:
                return Optional(self._overflow[i])
        return None

    def get_raw_span[
        origin: Origin
    ](self, name: StringSpan, ref[origin] path_bytes: Bytes) -> Optional[
        Span[UInt8, ImmOrigin(origin)]
    ]:
        if case .some(slot) = self.get_slot(name):
            var s = Int(slot.start)
            var n = Int(slot.length)
            if s >= 0 and s + n <= len(path_bytes):
                return Optional(
                    path_bytes.as_span()
                    .unsafe_subspan(offset=s, length=n)
                    .unsafe_origin_cast[ImmOrigin(origin)]()
                )
        return None

    def get(self, name: StringSpan, path_bytes: Bytes) -> Optional[Bytes]:
        """Returns the slice for `name` (zero-copy when no `%` encoding is present).
        """
        if case .some(slot) = self.get_slot(name):
            var s = Int(slot.start)
            var n = Int(slot.length)
            if s < 0 or s + n > len(path_bytes):
                return None
            var sp = path_bytes.as_span().unsafe_subspan(offset=s, length=n)
            var has_pct = False
            for i in range(len(sp)):
                if sp[i] == UInt8(ord("%")):
                    has_pct = True
                    break
            if not has_pct:
                return Optional(path_bytes.slice(s, s + n))
            var bm = BytesMut(capacity=n)
            var i = 0
            while i < n:
                if sp[i] == UInt8(ord("%")) and i + 2 < n:
                    var hi = _hex_val(sp[i + 1])
                    var lo = _hex_val(sp[i + 2])
                    if hi >= 0 and lo >= 0:
                        bm.push(UInt8((hi << 4) | lo))
                        i += 3
                        continue
                bm.push(sp[i])
                i += 1
            return Optional(bm^.freeze())
        return None


# ===-----------------------------------------------------------------------===#
# Type-Keyed State Slots (Multi-State AppState & ShardState)
# ===-----------------------------------------------------------------------===#


struct _TypeStateSlot(Deinitable, Movable, Send):
    var ptr: MutOpaquePointer[MutUntrackedOrigin]
    var type_hash: UInt64
    var type_name: StaticString
    var drop_fn: def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None

    def __init__(
        out self,
        ptr: MutOpaquePointer[MutUntrackedOrigin],
        type_hash: UInt64,
        type_name: StaticString,
        drop_fn: def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None,
    ):
        self.ptr = ptr
        self.type_hash = type_hash
        self.type_name = type_name
        self.drop_fn = drop_fn

    def __init__(out self, *, deinit move: Self):
        self.ptr = move.ptr
        self.type_hash = move.type_hash
        self.type_name = move.type_name
        self.drop_fn = move.drop_fn

    def __deinit__(deinit self):
        self.drop_fn(self.ptr)


struct _ShardStateSlot(Deinitable, Movable):
    """Per-shard `!Send` type-keyed state slot."""

    var ptr: MutOpaquePointer[MutUntrackedOrigin]
    var type_hash: UInt64
    var type_name: StaticString
    var drop_fn: def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None

    def __init__(
        out self,
        ptr: MutOpaquePointer[MutUntrackedOrigin],
        type_hash: UInt64,
        type_name: StaticString,
        drop_fn: def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None,
    ):
        self.ptr = ptr
        self.type_hash = type_hash
        self.type_name = type_name
        self.drop_fn = drop_fn

    def __init__(out self, *, deinit move: Self):
        self.ptr = move.ptr
        self.type_hash = move.type_hash
        self.type_name = move.type_name
        self.drop_fn = move.drop_fn

    def __deinit__(deinit self):
        self.drop_fn(self.ptr)


@inline(.always)
def _lookup_app_state_ptr(
    slots_opt: Optional[ImmPointer[List[_TypeStateSlot], ImmUntrackedOrigin]],
    expected_hash: UInt64,
    expected_name: StaticString,
) -> Optional[MutOpaquePointer[MutUntrackedOrigin]]:
    if case .some(slots_ptr) = slots_opt:
        ref slots = slots_ptr[]
        for i in range(len(slots)):
            if (
                slots[i].type_hash == expected_hash
                and slots[i].type_name == expected_name
            ):
                return Optional(slots[i].ptr)
    return None


@inline(.always)
def _lookup_shard_state_ptr(
    slots_opt: Optional[ImmPointer[List[_ShardStateSlot], ImmUntrackedOrigin]],
    expected_hash: UInt64,
    expected_name: StaticString,
) -> Optional[MutOpaquePointer[MutUntrackedOrigin]]:
    if case .some(slots_ptr) = slots_opt:
        ref slots = slots_ptr[]
        for i in range(len(slots)):
            if (
                slots[i].type_hash == expected_hash
                and slots[i].type_name == expected_name
            ):
                return Optional(slots[i].ptr)
    return None


# ===-----------------------------------------------------------------------===#
# RequestParts
# ===-----------------------------------------------------------------------===#


struct RequestParts(Deinitable, Movable):
    """Non-body HTTP request metadata passed to `FromRequestParts` and `FromRequest`.
    """

    var method: Method
    var uri: Uri
    var version: Version
    var headers: HeaderMap
    var extensions: Extensions
    var connection_info: Optional[ArcConnectionInfo]
    var path_params: PathParams
    var limits: WebLimitsConfig
    var body_limit: Int
    var body_limit_explicit: Bool
    var shard_id: Int
    var stop_token: StopToken
    var _app_states: Optional[
        ImmPointer[List[_TypeStateSlot], ImmUntrackedOrigin]
    ]
    var _shard_states: Optional[
        ImmPointer[List[_ShardStateSlot], ImmUntrackedOrigin]
    ]
    var _scratch: Optional[MutPointer[ResponseScratchPool, MutUntrackedOrigin]]
    var _stream_tracker: Optional[
        MutPointer[ShardStreamTracker, MutUntrackedOrigin]
    ]

    def __init__(
        out self,
        var method: Method = Method.GET,
        var uri: Uri = Uri(),
        version: Version = Version.HTTP_1_1,
        var headers: HeaderMap = HeaderMap(),
        var extensions: Extensions = Extensions(),
        var connection_info: Optional[ArcConnectionInfo] = None,
        var path_params: PathParams = PathParams(),
        limits: WebLimitsConfig = WebLimitsConfig(),
        body_limit: Int = 4 * 1024 * 1024,
        body_limit_explicit: Bool = False,
        shard_id: Int = 0,
        stop_token: StopToken = StopToken(),
    ):
        self.method = method^
        self.uri = uri^
        self.version = version
        self.headers = headers^
        self.extensions = extensions^
        self.connection_info = connection_info^
        self.path_params = path_params^
        self.limits = limits
        self.body_limit = body_limit
        self.body_limit_explicit = body_limit_explicit
        self.shard_id = shard_id
        self.stop_token = stop_token.copy()
        self._app_states = None
        self._shard_states = None
        self._scratch = None
        self._stream_tracker = None

    @staticmethod
    def from_request(
        var req: Request,
        var path_params: PathParams = PathParams(),
        body_limit: Int = 4 * 1024 * 1024,
        body_limit_explicit: Bool = False,
        shard_id: Int = 0,
        stop_token: StopToken = StopToken(),
        limits: WebLimitsConfig = WebLimitsConfig(),
    ) -> Tuple[RequestParts, Body]:
        """Moves `Request` fields into `(RequestParts, Body)` with zero copies.
        """
        var ver = req.version
        var m = Pointer(to=req.method).unsafe_take_pointee()
        var u = Pointer(to=req.uri).unsafe_take_pointee()
        var h = Pointer(to=req.headers).unsafe_take_pointee()
        var b = Pointer(to=req.body).unsafe_take_pointee()
        var e = Pointer(to=req.extensions).unsafe_take_pointee()
        var ci = Pointer(to=req.connection_info).unsafe_take_pointee()
        forget_deinit(req^)
        var parts = RequestParts(
            method=m^,
            uri=u^,
            version=ver,
            headers=h^,
            extensions=e^,
            connection_info=ci^,
            path_params=path_params^,
            limits=limits,
            body_limit=body_limit,
            body_limit_explicit=body_limit_explicit,
            shard_id=shard_id,
            stop_token=stop_token,
        )
        return (parts^, b^)

    @inline(.always)
    def effective_json_limit(self) -> Int:
        var limit = self.limits.json_max_bytes
        if self.body_limit_explicit and self.body_limit < limit:
            return self.body_limit
        if (
            self.body_limit < limit
            and self.limits.json_max_bytes == 2 * 1024 * 1024
        ):
            return self.body_limit
        return limit

    @inline(.always)
    def effective_form_limit(self) -> Int:
        var limit = self.limits.form_max_bytes
        if self.body_limit_explicit and self.body_limit < limit:
            return self.body_limit
        if (
            self.body_limit < limit
            and self.limits.form_max_bytes == 2 * 1024 * 1024
        ):
            return self.body_limit
        return limit

    @inline(.always)
    def effective_multipart_limit(self, default_max: Int) -> Int:
        if self.body_limit_explicit and self.body_limit < default_max:
            return self.body_limit
        return default_max

    def into_request(deinit self, var body: Body = Body.empty()) -> Request:
        return Request(
            method=self.method^,
            uri=self.uri^,
            version=self.version,
            headers=self.headers^,
            body=body^,
            extensions=self.extensions^,
            connection_info=self.connection_info^,
        )

    @inline(.always)
    def scratch_ptr(
        self,
    ) -> Optional[MutPointer[ResponseScratchPool, MutUntrackedOrigin]]:
        return self._scratch

    @inline(.always)
    def stream_tracker_ptr(
        self,
    ) -> Optional[MutPointer[ShardStreamTracker, MutUntrackedOrigin]]:
        return self._stream_tracker


# ===-----------------------------------------------------------------------===#
# Extractor Traits (`FromRequestParts` & `FromRequest`)
# ===-----------------------------------------------------------------------===#


trait FromRequest(Deinitable, Movable):
    """Body-consuming (or general) HTTP request extractor."""

    comptime RejectionType: IntoResponse & Deinitable = Rejection

    @staticmethod
    def from_request[
        I: Io
    ](mut io: I, mut parts: RequestParts, var body: Body) raises (
        Self.RejectionType
    ) -> Self:
        ...


trait FromRequestParts(FromRequest):
    """Non-body HTTP request extractor (may appear multiple times before final `FromRequest`).
    """

    @staticmethod
    def from_request_parts(
        mut parts: RequestParts,
    ) raises Self.RejectionType -> Self:
        ...

    @staticmethod
    @inline(.always)
    def from_request[
        I: Io
    ](mut io: I, mut parts: RequestParts, var body: Body) raises (
        Self.RejectionType
    ) -> Self:
        _ = io
        _ = body^
        return Self.from_request_parts(parts)


# ===-----------------------------------------------------------------------===#
# Percent Decoding & Scalar Parsing Helpers (Zero Alloc Fast Paths)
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


def percent_decode_span(
    raw: Span[UInt8, _],
    plus_as_space: Bool = False,
    err_code: WebErrorCode = WebErrorCode.BAD_REQUEST,
) raises Rejection -> String:
    """Percent-decodes `raw`, validating hex escapes and strict UTF-8."""
    var n = len(raw)
    if n == 0:
        return String()
    var has_pct_or_plus = False
    for i in range(n):
        var b = raw[i]
        if b == UInt8(ord("%")) or (plus_as_space and b == UInt8(ord("+"))):
            has_pct_or_plus = True
            break
    if not has_pct_or_plus:
        if not validate_utf8(raw):
            raise Rejection.bad_request("invalid utf-8 in parameter", err_code)
        return String(unsafe_from_utf8=raw)

    var buf = List[UInt8](capacity=n)
    var i = 0
    while i < n:
        var b = raw[i]
        if plus_as_space and b == UInt8(ord("+")):
            buf.append(UInt8(ord(" ")))
            i += 1
        elif b == UInt8(ord("%")):
            if i + 2 >= n:
                raise Rejection.bad_request(
                    "truncated percent escape", err_code
                )
            var hi = _hex_val(raw[i + 1])
            var lo = _hex_val(raw[i + 2])
            if hi < 0 or lo < 0:
                raise Rejection.bad_request("invalid percent escape", err_code)
            buf.append(UInt8((hi << 4) | lo))
            i += 3
        else:
            buf.append(b)
            i += 1
    if not validate_utf8(Span(buf)):
        raise Rejection.bad_request("invalid utf-8 in parameter", err_code)
    return String(unsafe_from_utf8=Span(buf))


def _parse_i64_span(
    sp: Span[UInt8, _], err_code: WebErrorCode
) raises Rejection -> Int64:
    var n = len(sp)
    if n == 0:
        raise Rejection.bad_request("empty integer parameter", err_code)
    var i = 0
    var neg = False
    if sp[0] == UInt8(ord("-")):
        neg = True
        i = 1
    elif sp[0] == UInt8(ord("+")):
        i = 1
    if i >= n:
        raise Rejection.bad_request("invalid integer parameter", err_code)
    var acc: UInt64 = 0
    var limit: UInt64 = UInt64(9223372036854775808) if neg else UInt64(
        9223372036854775807
    )
    while i < n:
        var b = sp[i]
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            raise Rejection.bad_request("invalid integer parameter", err_code)
        var d = UInt64(b - UInt8(ord("0")))
        if acc > (limit - d) // UInt64(10):
            raise Rejection.bad_request("integer parameter overflow", err_code)
        acc = acc * UInt64(10) + d
        i += 1
    if neg:
        if acc == UInt64(9223372036854775808):
            return Int64.min
        return -Int64(acc)
    return Int64(acc)


def _parse_u64_span(
    sp: Span[UInt8, _], err_code: WebErrorCode
) raises Rejection -> UInt64:
    var n = len(sp)
    if n == 0:
        raise Rejection.bad_request(
            "empty unsigned integer parameter", err_code
        )
    var acc: UInt64 = 0
    for i in range(n):
        var b = sp[i]
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            raise Rejection.bad_request("invalid unsigned integer", err_code)
        var d = UInt64(b - UInt8(ord("0")))
        if acc > (UInt64.max - d) // UInt64(10):
            raise Rejection.bad_request("unsigned integer overflow", err_code)
        acc = acc * UInt64(10) + d
    return acc


def _parse_bool_span(
    sp: Span[UInt8, _], err_code: WebErrorCode
) raises Rejection -> Bool:
    if sp == "true".as_bytes() or sp == "1".as_bytes():
        return True
    if sp == "false".as_bytes() or sp == "0".as_bytes():
        return False
    raise Rejection.bad_request("invalid boolean parameter", err_code)


def _parse_f64_span(
    sp: Span[UInt8, _], err_code: WebErrorCode
) raises Rejection -> Float64:
    var n = len(sp)
    if n == 0:
        raise Rejection.bad_request("empty float parameter", err_code)
    if not validate_utf8(sp):
        raise Rejection.bad_request("invalid float parameter", err_code)
    var s = String(unsafe_from_utf8=sp)
    try:
        return atof(s)
    except:
        raise Rejection.bad_request("invalid float parameter", err_code)


def _parse_scalar_field[
    T: Defaultable & Deinitable & Movable
](
    raw: Span[UInt8, _],
    plus_as_space: Bool,
    err_code: WebErrorCode,
    mut dst: T,
) raises Rejection:
    comptime if T == Int:
        var v = _parse_i64_span(raw, err_code)
        Pointer(to=dst).unsafe_bitcast[Int]()[] = Int(v)
    elif T == Int64:
        Pointer(to=dst).unsafe_bitcast[Int64]()[] = _parse_i64_span(
            raw, err_code
        )
    elif T == Int32:
        var v = _parse_i64_span(raw, err_code)
        if v < Int64(Int32.min) or v > Int64(Int32.max):
            raise Rejection.bad_request("int32 overflow", err_code)
        Pointer(to=dst).unsafe_bitcast[Int32]()[] = Int32(v)
    elif T == Int16:
        var v = _parse_i64_span(raw, err_code)
        if v < Int64(Int16.min) or v > Int64(Int16.max):
            raise Rejection.bad_request("int16 overflow", err_code)
        Pointer(to=dst).unsafe_bitcast[Int16]()[] = Int16(v)
    elif T == Int8:
        var v = _parse_i64_span(raw, err_code)
        if v < Int64(Int8.min) or v > Int64(Int8.max):
            raise Rejection.bad_request("int8 overflow", err_code)
        Pointer(to=dst).unsafe_bitcast[Int8]()[] = Int8(v)
    elif T == UInt:
        var v = _parse_u64_span(raw, err_code)
        Pointer(to=dst).unsafe_bitcast[UInt]()[] = UInt(v)
    elif T == UInt64:
        Pointer(to=dst).unsafe_bitcast[UInt64]()[] = _parse_u64_span(
            raw, err_code
        )
    elif T == UInt32:
        var v = _parse_u64_span(raw, err_code)
        if v > UInt64(UInt32.max):
            raise Rejection.bad_request("uint32 overflow", err_code)
        Pointer(to=dst).unsafe_bitcast[UInt32]()[] = UInt32(v)
    elif T == UInt16:
        var v = _parse_u64_span(raw, err_code)
        if v > UInt64(UInt16.max):
            raise Rejection.bad_request("uint16 overflow", err_code)
        Pointer(to=dst).unsafe_bitcast[UInt16]()[] = UInt16(v)
    elif T == UInt8:
        var v = _parse_u64_span(raw, err_code)
        if v > UInt64(UInt8.max):
            raise Rejection.bad_request("uint8 overflow", err_code)
        Pointer(to=dst).unsafe_bitcast[UInt8]()[] = UInt8(v)
    elif T == Float64:
        Pointer(to=dst).unsafe_bitcast[Float64]()[] = _parse_f64_span(
            raw, err_code
        )
    elif T == Float32:
        Pointer(to=dst).unsafe_bitcast[Float32]()[] = Float32(
            _parse_f64_span(raw, err_code)
        )
    elif T == Bool:
        Pointer(to=dst).unsafe_bitcast[Bool]()[] = _parse_bool_span(
            raw, err_code
        )
    elif T == String:
        var decoded = percent_decode_span(raw, plus_as_space, err_code)
        Pointer(to=dst).unsafe_bitcast[String]()[] = decoded^
    elif T == Bytes:
        var decoded = percent_decode_span(raw, plus_as_space, err_code)
        Pointer(to=dst).unsafe_bitcast[Bytes]()[] = Bytes.copy_from(
            decoded.as_bytes()
        )
    else:
        raise Rejection.bad_request(
            "unsupported extractor field type", err_code
        )


def _is_scalar_field_type[T: AnyType]() -> Bool:
    return (
        T == Int
        or T == Int64
        or T == Int32
        or T == Int16
        or T == Int8
        or T == UInt
        or T == UInt64
        or T == UInt32
        or T == UInt16
        or T == UInt8
        or T == Float64
        or T == Float32
        or T == Bool
        or T == String
        or T == Bytes
    )


# ===-----------------------------------------------------------------------===#
# Path[T] Extractor
# ===-----------------------------------------------------------------------===#


struct Path[T: Defaultable & Deinitable & Movable](
    Copyable where conforms_to(T, Copyable),
    Deinitable,
    FromRequestParts,
    Movable,
    Send where conforms_to(T, Send),
):
    """Typed path parameter extractor (`Path[Int]`, `Path[String]`, or struct via `reflect[T]`).
    """

    var value: Self.T

    @inline(.always)
    def __init__(out self, var value: Self.T):
        self.value = value^

    @inline(.always)
    def into_value(deinit self) -> Self.T:
        return self.value^

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        var path_bytes = parts.uri.path()
        var path_sp = path_bytes.as_span()

        comptime if _is_scalar_field_type[Self.T]():
            if len(parts.path_params) == 0:
                raise Rejection.bad_request(
                    "missing path parameter", WebErrorCode.INVALID_PATH_PARAM
                )
            var slot = parts.path_params.slot_at(0)
            var s = Int(slot.start)
            var n = Int(slot.length)
            if s < 0 or s + n > len(path_sp):
                raise Rejection.bad_request(
                    "invalid path parameter span",
                    WebErrorCode.INVALID_PATH_PARAM,
                )
            var raw = path_sp.unsafe_subspan(offset=s, length=n)
            var out = Self.T()
            _parse_scalar_field(
                raw, False, WebErrorCode.INVALID_PATH_PARAM, out
            )
            return Self(out^)
        elif reflect[Self.T].is_struct():
            var out = Self.T()
            comptime count = reflect[Self.T].field_count()
            comptime names = reflect[Self.T].field_names()
            comptime for idx in range(count):
                comptime fname = materialize[names[idx]]()
                comptime FT = reflect[Self.T].FieldAt[idx].T
                comptime assert (
                    conforms_to(FT, Defaultable)
                    and conforms_to(FT, Deinitable)
                    and conforms_to(FT, Movable)
                ), (
                    "Path[T] struct fields must be Defaultable & Deinitable &"
                    " Movable"
                )
                var slot_opt = parts.path_params.get_slot(fname)
                if not slot_opt:
                    raise Rejection.bad_request(
                        "missing path parameter",
                        WebErrorCode.INVALID_PATH_PARAM,
                    )
                var slot = slot_opt.unsafe_take()
                var s = Int(slot.start)
                var n = Int(slot.length)
                if s < 0 or s + n > len(path_sp):
                    raise Rejection.bad_request(
                        "invalid path parameter span",
                        WebErrorCode.INVALID_PATH_PARAM,
                    )
                var raw = path_sp.unsafe_subspan(offset=s, length=n)
                var dst_ptr = Pointer(
                    to=reflect[Self.T].field_ref[idx](out)
                ).unsafe_bitcast[
                    downcast[FT, Defaultable & Deinitable & Movable]
                ]()
                _parse_scalar_field(
                    raw, False, WebErrorCode.INVALID_PATH_PARAM, dst_ptr[]
                )
            return Self(out^)
        else:
            raise Rejection.bad_request(
                "unsupported Path[T] type", WebErrorCode.INVALID_PATH_PARAM
            )


# ===-----------------------------------------------------------------------===#
# Query[T] & QueryParams
# ===-----------------------------------------------------------------------===#


struct QueryParams(
    Copyable, Defaultable, Deinitable, FromRequestParts, Movable, Send
):
    """Raw query-string view offering zero-alloc iteration and on-demand percent decoding.
    """

    var raw_query: Bytes

    @inline(.always)
    def __init__(out self):
        self.raw_query = Bytes()

    @inline(.always)
    def __init__(out self, var raw_query: Bytes):
        self.raw_query = raw_query^

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        if case .some(q) = parts.uri.query():
            return Self(q.copy())
        return Self()

    def get(self, key: StringSpan) raises Rejection -> Optional[String]:
        var qsp = self.raw_query.as_span()
        var n = len(qsp)
        if n == 0:
            return None
        var key_b = key.as_bytes()
        var pos = 0
        while pos <= n:
            var amp = pos
            while amp < n and qsp[amp] != UInt8(ord("&")):
                amp += 1
            if amp > pos:
                var eq = -1
                for j in range(pos, amp):
                    if qsp[j] == UInt8(ord("=")):
                        eq = j
                        break
                var k_sp = qsp.unsafe_subspan(
                    offset=pos, length=eq - pos
                ) if eq >= 0 else qsp.unsafe_subspan(
                    offset=pos, length=amp - pos
                )
                var v_sp = (
                    qsp.unsafe_subspan(
                        offset=eq + 1, length=amp - (eq + 1)
                    ) if eq
                    >= 0 else Span[UInt8, origin_of(qsp)]()
                )
                if k_sp == key_b:
                    return Optional(
                        percent_decode_span(
                            v_sp,
                            plus_as_space=True,
                            err_code=WebErrorCode.INVALID_QUERY,
                        )
                    )
            pos = amp + 1
        return None


def _try_assign_optional_scalar[
    OptT: Defaultable & Deinitable & Movable
](
    raw: Span[UInt8, _],
    plus_as_space: Bool,
    err_code: WebErrorCode,
    mut dst: OptT,
) raises Rejection -> Bool:
    """Attempts to parse `raw` into any `Optional[Scalar]`; returns `False` if unsupported.
    """
    comptime if reflect[OptT].base_name() == "Optional" and conforms_to(
        OptT, IterableOwned
    ):
        comptime Elem = downcast[OptT, IterableOwned].IteratorOwnedType.Element
        comptime if (
            OptT == Optional[Elem]
            and _is_scalar_field_type[Elem]()
            and conforms_to(Elem, Defaultable)
            and conforms_to(Elem, Deinitable)
            and conforms_to(Elem, Movable)
        ):
            comptime ScalarElem = downcast[
                Elem, Defaultable & Deinitable & Movable
            ]
            var v = ScalarElem()
            _parse_scalar_field(raw, plus_as_space, err_code, v)
            Pointer(to=dst).unsafe_bitcast[
                Optional[downcast[Elem, Movable]]
            ]()[] = Optional(rebind_var[downcast[Elem, Movable]](v^))
            return True
    return False


def _try_assign_optional_query[
    OptT: Defaultable & Deinitable & Movable
](raw: Span[UInt8, _], mut dst: OptT) raises Rejection -> Bool:
    """Attempts to parse `raw` into any `Optional[Scalar]` for query parameters.
    """
    return _try_assign_optional_scalar(
        raw, True, WebErrorCode.INVALID_QUERY, dst
    )


def _is_optional_query_type[T: AnyType]() -> Bool:
    comptime if reflect[T].base_name() == "Optional" and conforms_to(
        T, IterableOwned
    ):
        comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
        return T == Optional[Elem] and _is_scalar_field_type[Elem]()
    return False


struct Query[T: Defaultable & Deinitable & Movable](
    Copyable where conforms_to(T, Copyable),
    Deinitable,
    FromRequestParts,
    Movable,
    Send where conforms_to(T, Send),
):
    """Typed query-string extractor decoding `application/x-www-form-urlencoded` pairs via `reflect[T]`.
    """

    var value: Self.T

    @inline(.always)
    def __init__(out self, var value: Self.T):
        self.value = value^

    @inline(.always)
    def into_value(deinit self) -> Self.T:
        return self.value^

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        comptime if Self.T == QueryParams:
            var qp = QueryParams.from_request_parts(parts)
            return Self(rebind_var[Self.T](qp^))
        comptime if not reflect[Self.T].is_struct():
            raise Rejection.bad_request(
                "Query[T] requires a struct type", WebErrorCode.INVALID_QUERY
            )
        var out = Self.T()
        comptime count = reflect[Self.T].field_count()
        comptime names = reflect[Self.T].field_names()
        var seen = Array[Bool, count](fill=False)

        if case .some(qbytes) = parts.uri.query():
            var qsp = qbytes.as_span()
            var n = len(qsp)
            var pos = 0
            while pos <= n:
                var amp = pos
                while amp < n and qsp[amp] != UInt8(ord("&")):
                    amp += 1
                if amp > pos:
                    var eq = -1
                    for j in range(pos, amp):
                        if qsp[j] == UInt8(ord("=")):
                            eq = j
                            break
                    var k_sp = qsp.unsafe_subspan(
                        offset=pos, length=eq - pos
                    ) if eq >= 0 else qsp.unsafe_subspan(
                        offset=pos, length=amp - pos
                    )
                    var v_sp = (
                        qsp.unsafe_subspan(
                            offset=eq + 1, length=amp - (eq + 1)
                        ) if eq
                        >= 0 else Span[UInt8, origin_of(qsp)]()
                    )
                    # Validate key percent-encoding even if unknown.
                    var k_dec = percent_decode_span(
                        k_sp,
                        plus_as_space=True,
                        err_code=WebErrorCode.INVALID_QUERY,
                    )
                    comptime for idx in range(count):
                        comptime fname = materialize[names[idx]]()
                        comptime FT = reflect[Self.T].FieldAt[idx].T
                        comptime assert (
                            conforms_to(FT, Defaultable)
                            and conforms_to(FT, Deinitable)
                            and conforms_to(FT, Movable)
                        ), (
                            "Query[T] fields must be Defaultable & Deinitable &"
                            " Movable"
                        )
                        if k_dec.as_bytes() == fname.as_bytes():
                            var dst_ptr = Pointer(
                                to=reflect[Self.T].field_ref[idx](out)
                            ).unsafe_bitcast[
                                downcast[FT, Defaultable & Deinitable & Movable]
                            ]()
                            comptime if _is_optional_query_type[FT]():
                                _ = _try_assign_optional_query(v_sp, dst_ptr[])
                            else:
                                _parse_scalar_field(
                                    v_sp,
                                    True,
                                    WebErrorCode.INVALID_QUERY,
                                    dst_ptr[],
                                )
                            seen[idx] = True
                pos = amp + 1

        comptime for idx in range(count):
            comptime FT = reflect[Self.T].FieldAt[idx].T
            comptime if not _is_optional_query_type[FT]():
                if not seen[idx]:
                    raise Rejection.bad_request(
                        "missing required query parameter",
                        WebErrorCode.INVALID_QUERY,
                    )
        return Self(out^)


# ===-----------------------------------------------------------------------===#
# Headers, State[S], ShardState[S], Extension[T], ConnInfo
# ===-----------------------------------------------------------------------===#


struct Headers(
    Copyable, Defaultable, Deinitable, FromRequestParts, Movable, Send
):
    """Snapshot of request `HeaderMap`."""

    var inner: HeaderMap

    @inline(.always)
    def __init__(out self):
        self.inner = HeaderMap()

    @inline(.always)
    def __init__(out self, var inner: HeaderMap):
        self.inner = inner^

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        return Self(parts.headers.copy())

    @inline(.always)
    def get(self, id: HeaderId) -> Optional[Bytes]:
        return self.inner.get(id)

    @inline(.always)
    def get(self, name: StringSpan) -> Optional[Bytes]:
        return self.inner.get(name)

    @inline(.always)
    def get_span(
        ref self, id: HeaderId
    ) -> Optional[Span[UInt8, ImmOrigin(origin_of(self.inner))]]:
        return self.inner.get_span(id)

    @inline(.always)
    def contains(self, id: HeaderId) -> Bool:
        return self.inner.contains(id)

    @inline(.always)
    def get_all_into(self, id: HeaderId, mut out: List[Bytes]):
        self.inner.get_all_into(id, out)


struct State[S: Copyable & Deinitable & Send](
    Copyable,
    Deinitable,
    FromRequestParts,
    Movable,
    Send,
):
    """Shared `Send + Copyable` application state extractor (supports multiple registered state types).
    """

    var value: Self.S

    @inline(.always)
    def __init__(out self, var value: Self.S):
        self.value = value^

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        comptime expected_name: StaticString = reflect[Self.S].name()
        comptime expected_hash: UInt64 = _type_fnv1a_64(expected_name)
        if case .some(raw) = _lookup_app_state_ptr(
            parts._app_states, expected_hash, expected_name
        ):
            var ptr = raw.unsafe_bitcast[Self.S]()
            return Self(ptr[].copy())
        raise Rejection.internal("application state not configured")

    @inline(.always)
    def get(ref self) -> ref[self] Self.S:
        return self.value


struct StateRef[S: Deinitable & Send](
    Copyable,
    Deinitable,
    FromRequestParts,
    Movable,
    Send,
):
    """Zero-copy borrowed view of shared `Send` application state (no per-request clone).
    """

    var _ptr: ImmPointer[Self.S, ImmUntrackedOrigin]

    @doc_hidden
    @inline(.always)
    def __init__(out self, ptr: ImmPointer[Self.S, ImmUntrackedOrigin]):
        self._ptr = ptr

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        comptime expected_name: StaticString = reflect[Self.S].name()
        comptime expected_hash: UInt64 = _type_fnv1a_64(expected_name)
        if case .some(raw) = _lookup_app_state_ptr(
            parts._app_states, expected_hash, expected_name
        ):
            var ptr = (
                raw.unsafe_bitcast[Self.S]()
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUntrackedOrigin]()
            )
            return Self(ptr)
        raise Rejection.internal("application state not configured")

    @inline(.always)
    def get(self) -> ref[self] Self.S:
        return self._ptr.unsafe_origin_cast[origin_of(self)]()[]

    @inline(.always)
    def as_ptr(self) -> ImmPointer[Self.S, ImmUntrackedOrigin]:
        return self._ptr


struct ShardState[S: Movable & Deinitable](
    Copyable, Deinitable, FromRequestParts, Movable
):
    """Per-shard `!Send` state extractor (zero locks, zero atomics, compile-time `!Send`).
    """

    var _ptr: MutPointer[Self.S, MutUntrackedOrigin]

    @doc_hidden
    @inline(.always)
    def __init__(out self, ptr: MutPointer[Self.S, MutUntrackedOrigin]):
        self._ptr = ptr

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        comptime expected_name: StaticString = reflect[Self.S].name()
        comptime expected_hash: UInt64 = _type_fnv1a_64(expected_name)
        if case .some(raw) = _lookup_shard_state_ptr(
            parts._shard_states, expected_hash, expected_name
        ):
            return Self(raw.unsafe_bitcast[Self.S]())
        raise Rejection.internal("shard state not configured")

    @inline(.always)
    def get(ref self) -> ref[self] Self.S:
        return self._ptr[]

    @inline(.always)
    def get_mut(mut self) -> ref[self] Self.S:
        return self._ptr[]

    @inline(.always)
    def as_mut_ptr(self) -> MutPointer[Self.S, MutUntrackedOrigin]:
        return self._ptr


struct Extension[T: Copyable & Send & Deinitable](
    Copyable, Deinitable, FromRequestParts, Movable, Send
):
    """Extracts a `T` previously inserted into `req.extensions` by middleware.
    """

    var value: Self.T

    @inline(.always)
    def __init__(out self, var value: Self.T):
        self.value = value^

    @inline(.always)
    def into_value(deinit self) -> Self.T:
        return self.value^

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        if case .some(ptr) = parts.extensions.get[Self.T]():
            return Self(ptr[].copy())
        raise Rejection.internal("missing request extension")


struct ConnInfo(Copyable, Deinitable, FromRequestParts, Movable, Send):
    """Extracts per-connection peer/local address and TLS metadata (`ArcConnectionInfo`).
    """

    var info: ArcConnectionInfo

    @inline(.always)
    def __init__(out self, var info: ArcConnectionInfo):
        self.info = info^

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        if case .some(ref ci) = parts.connection_info:
            return Self(ci.copy())
        raise Rejection.internal("missing connection info")


# ===-----------------------------------------------------------------------===#
# Body Limit Pre-Check & Body-Consuming Extractors (`RawBytes`, `Text`)
# ===-----------------------------------------------------------------------===#


def parse_decimal_int(sp: Span[UInt8, _]) -> Optional[Int]:
    var n = len(sp)
    if n == 0:
        return None
    var acc: Int = 0
    for i in range(n):
        var b = sp[i]
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            return None
        var d = Int(b - UInt8(ord("0")))
        if acc > (Int.max - d) // 10:
            return None
        acc = acc * 10 + d
    return Optional(acc)


def check_content_length_and_collect[
    I: Io
](
    mut io: I, mut parts: RequestParts, var body: Body, max_bytes: Int
) raises Rejection -> Bytes:
    """Enforces `Content-Length` pre-check before reading, aborting unread streams on rejection.
    """
    if case .some(cl_span) = parts.headers.get_span(HeaderId.CONTENT_LENGTH):
        if case .some(cl) = parse_decimal_int(cl_span):
            if cl > max_bytes:
                body^.abort()
                raise Rejection.payload_too_large()
        else:
            body^.abort()
            var all_digits = len(cl_span) > 0
            for i in range(len(cl_span)):
                var b = cl_span[i]
                if b < UInt8(ord("0")) or b > UInt8(ord("9")):
                    all_digits = False
                    break
            if all_digits:
                raise Rejection.payload_too_large()
            raise Rejection.bad_request("invalid Content-Length")

    if body.is_empty():
        _ = body^
        return Bytes()
    if case .some(klen) = body.known_len():
        if klen > max_bytes:
            body^.abort()
            raise Rejection.payload_too_large()
    try:
        return body^.collect(io, max_bytes=max_bytes)
    except err:
        raise Rejection.from_http_error(err)


struct RawBytes(Copyable, Defaultable, Deinitable, FromRequest, Movable, Send):
    """Body-consuming extractor returning raw `Bytes` bounded by `parts.body_limit`.
    """

    var bytes: Bytes

    @inline(.always)
    def __init__(out self):
        self.bytes = Bytes()

    @inline(.always)
    def __init__(out self, var bytes: Bytes):
        self.bytes = bytes^

    @inline(.always)
    def into_bytes(deinit self) -> Bytes:
        return self.bytes^

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        var b = check_content_length_and_collect(
            io, parts, body^, parts.body_limit
        )
        return Self(b^)


struct Text(Copyable, Defaultable, Deinitable, FromRequest, Movable, Send):
    """Body-consuming extractor validating strict RFC 3629 UTF-8 into a `String`.
    """

    var text: String

    @inline(.always)
    def __init__(out self):
        self.text = String()

    @inline(.always)
    def __init__(out self, var text: String):
        self.text = text^

    @inline(.always)
    def into_string(deinit self) -> String:
        return self.text^

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        var b = check_content_length_and_collect(
            io, parts, body^, parts.body_limit
        )
        if len(b) == 0:
            return Self(String())
        if not validate_utf8(b.as_span()):
            raise Rejection.bad_request("invalid utf-8 in request body")
        return Self(String(unsafe_from_utf8=b.as_span()))
