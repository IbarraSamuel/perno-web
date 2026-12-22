"""Optional `perno_web_mojn` (`Mojn[T]`) W3 JSON benchmark server.

Strictly isolated to `-e mojn` so core `perno_web` and default `[feature.bench]`
remain 100% `mojn`-free.

Build with:
  pixi run -e mojn mojo build --Werror -O3 -I . -I perno_web_mojn \
    bench/bench_perno_web_mojn.mojo -o /tmp/bench_perno_web_mojn

Server mode (identical route, payload schema, and runtime flags to W3):
  --mode server-w3 [--port 0] [--cores 1] [--ready-file PATH]
"""

from std.atomic import Atomic, Ordering
from std.ffi import c_int, external_call
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.sys.arg import argv
from std.time import sleep

from perno import Runtime, RuntimeConfig, SockAddr
from perno.spi import DefaultProactor
from perno_http import ServerConfig
from perno_web import App
from perno_web.spi import serve_on_runtime
from perno_web_mojn import Mojn


comptime _BenchThreadFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin]
) thin -> MutOpaquePointer[MutUnsafeUntrackedOrigin]


struct _BenchThread(Movable):
    """Minimal POSIX `pthread_t` wrapper for benchmark ready-file notification.
    """

    var _handle: UInt
    var _active: Bool

    def __init__(out self):
        self._handle = 0
        self._active = False

    def __init__(out self, *, deinit move: Self):
        self._handle = move._handle
        self._active = move._active

    @staticmethod
    def spawn(
        entry: _BenchThreadFn, arg: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    ) raises -> Self:
        var t = Self()
        var h: UInt = 0
        var null_attr = Optional[MutOpaquePointer[MutUnsafeUntrackedOrigin]]()
        var rc = external_call["pthread_create", c_int](
            Pointer(to=h), null_attr, entry, arg
        )
        if rc != 0:
            raise Error(t"pthread_create failed with code {rc}")
        t._handle = h
        t._active = True
        return t^

    def join(mut self) -> Int32:
        if not self._active:
            return 0
        self._active = False
        var null_ret = Optional[
            MutPointer[
                Optional[MutOpaquePointer[MutUnsafeUntrackedOrigin]],
                MutUnsafeUntrackedOrigin,
            ]
        ]()
        return external_call["pthread_join", c_int](self._handle, null_ret)

    def __deinit__(deinit self):
        if self._active:
            var null_ret = Optional[
                MutPointer[
                    Optional[MutOpaquePointer[MutUnsafeUntrackedOrigin]],
                    MutUnsafeUntrackedOrigin,
                ]
            ]()
            _ = external_call["pthread_join", c_int](self._handle, null_ret)


@fieldwise_init
struct EchoReq(Copyable, Deinitable, Movable):
    var id: Int
    var name: String
    var active: Bool
    var score: Float64

    @inline(.always)
    def into_resp(deinit self) -> EchoResp:
        return EchoResp(self.id, self.name^, self.active, self.score, True)


@fieldwise_init
struct EchoResp(Copyable, Deinitable, Movable):
    var id: Int
    var name: String
    var active: Bool
    var score: Float64
    var ok: Bool


def _w3_echo_mojn(var body: Mojn[EchoReq]) -> Mojn[EchoResp]:
    return Mojn(body^.into_value().into_resp())


struct _ReadyWatchArgs(not Movable):
    var ready_flag: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    var bound_addr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin]
    var ready_file: String

    def __init__(
        out self,
        ready_flag: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin],
        bound_addr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin],
        ready_file: String,
    ):
        self.ready_flag = ready_flag
        self.bound_addr = bound_addr
        self.ready_file = ready_file


def _ready_watcher_entry(
    opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin],
) -> MutOpaquePointer[MutUnsafeUntrackedOrigin]:
    var arg = opaque.unsafe_bitcast[_ReadyWatchArgs]()
    while arg[].ready_flag[].load[ordering=Ordering.acquire]() == 0:
        sleep(0.002)
    var port = arg[].bound_addr[].port()
    if arg[].ready_file.byte_length() > 0:
        try:
            with open(arg[].ready_file, "w") as f:
                f.write(String(port))
        except:
            pass
    print("READY", port)
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def _parse_int(s: String, default_val: Int) -> Int:
    try:
        return Int(s)
    except:
        return default_val


def main() raises:
    var args = argv()
    var mode = String("server-w3")
    var port = 0
    var cores = 1
    var ready_file = String("")

    var i = 1
    while i < len(args):
        var a = String(args[i])
        if a == "--mode" and i + 1 < len(args):
            mode = String(args[i + 1])
            i += 2
        elif a == "--port" and i + 1 < len(args):
            port = _parse_int(String(args[i + 1]), 0)
            i += 2
        elif a == "--cores" and i + 1 < len(args):
            cores = _parse_int(String(args[i + 1]), 1)
            i += 2
        elif a == "--ready-file" and i + 1 < len(args):
            ready_file = String(args[i + 1])
            i += 2
        else:
            i += 1

    if mode != "server-w3":
        raise Error(
            String("bench_perno_web_mojn supports only server-w3, got: ", mode)
        )

    var cfg = ServerConfig()
    cfg.reuse_port = True
    cfg.backlog = 4096
    cfg.enable_h1 = True
    cfg.enable_h2 = False
    cfg.enable_h2c_prior_knowledge = False

    var app = App()
    app.post("/api/v1/echo", _w3_echo_mojn)

    var n_cores = cores if cores >= 1 else 1
    with Runtime[DefaultProactor](
        RuntimeConfig(
            num_p_shards=n_cores,
            enable_heartbeat=False,
            enable_signal_handler=True,
        )
    ) as rt:
        var bound_addr = SockAddr()
        var ready = Atomic[UInt8](0)
        var watch_arg = _ReadyWatchArgs(
            Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=bound_addr).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            ready_file,
        )
        var th = _BenchThread.spawn(
            _ready_watcher_entry,
            Pointer(to=watch_arg)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )
        var bind_addr = SockAddr.loopback(UInt16(port))
        var ob = Optional(
            Pointer(to=bound_addr).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
        )
        var rf = Optional(
            Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        serve_on_runtime(
            rt[],
            app^,
            bind_addr,
            cfg,
            on_bound=ob,
            ready_flag=rf,
        )
        _ = th.join()
        _ = th^
        _ = watch_arg^
        _ = ready
        _ = bound_addr
