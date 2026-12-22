"""Shared offset-0 `WaitNode` task box and tracked fiber spawner (`perno_web._task_box`).

Eliminates duplicated `WaitNode` + `MaybeUninit` + `alloc`/`dealloc` +
`ShardStreamTracker` boilerplate across `ws`, `sse`, `stream`, `static_files`,
`compression`, and `perno_web_mojn.ndjson`.
"""

from std.memory import (
    Allocation,
    Layout,
    MaybeUninit,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
    forget_deinit,
)

from perno import IoError
from perno.spi import Io, WaitNode, WorkerHandle
from perno_web.extract import ShardStreamTracker, WebIo


struct TrackedTaskBox[Payload: Deinitable & Movable](Deinitable, not Movable):
    """Offset-0 `WaitNode` heap box owning a spawned fiber payload and optional `ShardStreamTracker`.
    """

    var done_node: WaitNode
    var has_payload: Bool
    var payload: MaybeUninit[Self.Payload]
    var tracker: Optional[ShardStreamTracker]

    def __init__(
        out self,
        var payload: Self.Payload,
        var tracker: Optional[ShardStreamTracker],
    ):
        self.done_node = WaitNode()
        self.has_payload = True
        self.payload = MaybeUninit[Self.Payload](payload^)
        self.tracker = tracker^

    def __deinit__(deinit self):
        if self.has_payload:
            self.payload.unsafe_ptr().unsafe_deinit_pointee()
        forget_deinit(self.payload^)

    @inline(.always)
    def take_payload(mut self) -> Self.Payload:
        """Transfers ownership of the payload out of the box inside the fiber entry.
        """
        self.has_payload = False
        return self.payload.unsafe_ptr().unsafe_take_pointee()


def _tracked_task_done[
    Payload: Deinitable & Movable
](
    node_ptr: MutPointer[WaitNode, MutUnsafeUntrackedOrigin],
    mut worker: WorkerHandle,
):
    _ = worker
    var box_ptr = node_ptr.unsafe_bitcast[TrackedTaskBox[Payload]]()
    var tracker_opt = box_ptr[].tracker.copy()
    box_ptr.unsafe_deinit_pointee()
    dealloc(
        Allocation[TrackedTaskBox[Payload]](
            unsafe_owned_ptr=box_ptr,
            layout=Layout[TrackedTaskBox[Payload]].single(),
        )
    )
    if tracker_opt:
        var tr = tracker_opt.unsafe_take()
        tr.end_producer()


def _tracked_task_entry[
    Payload: Deinitable & Movable,
    entry: def(mut WebIo, var Payload) thin -> None,
](mut wio: WebIo, raw_arg: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var box_ptr = raw_arg.unsafe_bitcast[TrackedTaskBox[Payload]]()
    var payload = box_ptr[].take_payload()
    entry(wio, payload^)


def spawn_tracked_task[
    Payload: Deinitable & Movable,
    entry: def(mut WebIo, var Payload) thin -> None,
    I: Io,
](
    mut io: I,
    var payload: Payload,
    var tracker: Optional[ShardStreamTracker],
    usable_stack_bytes: Int = 0,
) raises IoError:
    """Allocates a `TrackedTaskBox[Payload]`, tracks it in `tracker`, and spawns `entry` via `WebIo`.

    On spawn failure, automatically decrements `tracker`, destroys `payload`,
    and frees the box before re-raising `IoError`.
    """
    var box_alloc = alloc(Layout[TrackedTaskBox[Payload]].single())
    var box_ptr = box_alloc^.unsafe_leak()

    var p_holder = MaybeUninit[Payload](payload^)
    var t_holder = MaybeUninit[Optional[ShardStreamTracker]](tracker.copy())
    var pp = p_holder.unsafe_ptr().unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    var tp = t_holder.unsafe_ptr().unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()

    def _mk_box() {imm pp, imm tp} -> TrackedTaskBox[Payload]:
        return TrackedTaskBox[Payload](
            pp.unsafe_take_pointee(),
            tp.unsafe_take_pointee(),
        )

    box_ptr.unsafe_write(init_with=_mk_box)
    forget_deinit(p_holder^)
    forget_deinit(t_holder^)

    box_ptr[].done_node.reset(resume_fn=_tracked_task_done[Payload])
    var wn_ptr = Pointer(to=box_ptr[].done_node).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    if case .some(ref tr) = tracker:
        tr.begin_producer()

    var wio = WebIo.from_io(io)
    try:
        wio.spawn_task(
            _tracked_task_entry[Payload, entry],
            box_ptr.unsafe_bitcast[NoneType](),
            wn_ptr,
            usable_stack_bytes,
        )
    except err:
        if case .some(ref tr) = tracker:
            tr.end_producer()
        box_ptr.unsafe_deinit_pointee()
        dealloc(
            Allocation[TrackedTaskBox[Payload]](
                unsafe_owned_ptr=box_ptr,
                layout=Layout[TrackedTaskBox[Payload]].single(),
            )
        )
        raise err


def spawn_tracked_task_with_cleanup[
    Payload: Deinitable & Movable,
    entry: def(mut WebIo, var Payload) thin -> None,
    on_fail: def(mut WebIo, var Payload) thin -> None,
    I: Io,
](
    mut io: I,
    var payload: Payload,
    var tracker: Optional[ShardStreamTracker],
    usable_stack_bytes: Int = 0,
) raises IoError:
    """Variant of `spawn_tracked_task` invoking `on_fail(wio, payload^)` before freeing if spawn fails.
    """
    var box_alloc = alloc(Layout[TrackedTaskBox[Payload]].single())
    var box_ptr = box_alloc^.unsafe_leak()

    var p_holder = MaybeUninit[Payload](payload^)
    var t_holder = MaybeUninit[Optional[ShardStreamTracker]](tracker.copy())
    var pp = p_holder.unsafe_ptr().unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    var tp = t_holder.unsafe_ptr().unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()

    def _mk_box() {imm pp, imm tp} -> TrackedTaskBox[Payload]:
        return TrackedTaskBox[Payload](
            pp.unsafe_take_pointee(),
            tp.unsafe_take_pointee(),
        )

    box_ptr.unsafe_write(init_with=_mk_box)
    forget_deinit(p_holder^)
    forget_deinit(t_holder^)

    box_ptr[].done_node.reset(resume_fn=_tracked_task_done[Payload])
    var wn_ptr = Pointer(to=box_ptr[].done_node).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    if case .some(ref tr) = tracker:
        tr.begin_producer()

    var wio = WebIo.from_io(io)
    try:
        wio.spawn_task(
            _tracked_task_entry[Payload, entry],
            box_ptr.unsafe_bitcast[NoneType](),
            wn_ptr,
            usable_stack_bytes,
        )
    except err:
        if case .some(ref tr) = tracker:
            tr.end_producer()
        if box_ptr[].has_payload:
            var dropped = box_ptr[].take_payload()
            on_fail(wio, dropped^)
        box_ptr.unsafe_deinit_pointee()
        dealloc(
            Allocation[TrackedTaskBox[Payload]](
                unsafe_owned_ptr=box_ptr,
                layout=Layout[TrackedTaskBox[Payload]].single(),
            )
        )
        raise err
