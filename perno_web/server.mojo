"""`perno_web` server facades: `WebUpgradeHandler`, `serve`, `serve_tls`, and `serve_on_runtime`."""

from std.atomic import Atomic
from std.memory import MutPointer
from std.sys import size_of

from perno.core.stop import StopToken
from perno.core.traits import Send, Sync
from perno.io.tcp import SockAddr, TcpListener
from perno.io.traits import Io
from perno.proactor import DefaultProactor
from perno.proactor.traits import Proactor
from perno.sched.runtime import Runtime, RuntimeConfig
from perno.service import Layer, Service
from perno_tls.acceptor import TlsAcceptor
from perno_tls.listener import TlsListener
from perno_http.date_cache import DateCache
from perno_http.request import Request
from perno_http.response import Response
from perno_http.server import HTTP_DEFAULT_FIBER_STACK_BYTES, HttpServer
from perno_http.server_config import ServerConfig, UpgradeHandler
from perno_http.service import MakeService
from perno_http.upgrade import UpgradedIo
from perno_web.extract import WebUpgradePayload
from perno_web.middleware import LayeredMakeService
from perno_web.router import App, AppMakeService, RouterService


# ===-----------------------------------------------------------------------===#
# WebUpgradeHandler (Dispatches WebUpgradePayload From resp.extensions)
# ===-----------------------------------------------------------------------===#


struct WebUpgradeHandler(
    Copyable, Defaultable, Deinitable, Movable, Send, UpgradeHandler
):
    """`UpgradeHandler` extracting `WebUpgradePayload` from `resp.extensions` (M3 WS hook).
    """

    @inline(.always)
    def __init__(out self):
        pass

    def on_upgrade[
        I: Io
    ](
        mut self,
        mut io: I,
        var upgraded: UpgradedIo,
        var req: Request,
        var resp: Response,
        stop_token: StopToken,
    ) raises:
        var opt = resp.extensions.remove[WebUpgradePayload]()
        if opt:
            var payload = opt.unsafe_take()
            payload^.invoke(io, upgraded^, req^, resp^, stop_token)
            return
        _ = req^
        _ = resp^
        _ = stop_token
        upgraded^.close(io)


# ===-----------------------------------------------------------------------===#
# Server Entry Points (`serve`, `serve_tls`, `serve_on_runtime`, `serve_listener`)
# ===-----------------------------------------------------------------------===#


def serve_on_runtime[
    P: Proactor,
    M: MakeService & Sync,
](
    mut rt: Runtime[P],
    mut make_svc: M,
    addr: SockAddr,
    config: ServerConfig = ServerConfig(),
    on_bound: Optional[MutPointer[SockAddr, MutUntrackedOrigin]] = None,
    ready_flag: Optional[MutPointer[Atomic[UInt8], MutUntrackedOrigin]] = None,
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Runs a `MakeService & Sync` across all P-core shards of `rt` with `WebUpgradeHandler`.
    """
    var srv = HttpServer(config.copy())
    srv.serve_all_shards(
        rt,
        addr,
        make_svc,
        WebUpgradeHandler(),
        on_bound=on_bound,
        ready_flag=ready_flag,
        usable_stack_bytes=usable_stack_bytes,
    )


def serve_on_runtime[
    P: Proactor,
](
    mut rt: Runtime[P],
    var app: App,
    addr: SockAddr,
    config: ServerConfig = ServerConfig(),
    on_bound: Optional[MutPointer[SockAddr, MutUntrackedOrigin]] = None,
    ready_flag: Optional[MutPointer[Atomic[UInt8], MutUntrackedOrigin]] = None,
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Runs `App` across all P-core shards of `rt`."""
    comptime assert (
        size_of[RouterService]() <= 256
    ), "RouterService must fit within 256 bytes"
    var make_svc = app^.into_make_service()
    serve_on_runtime(
        rt,
        make_svc,
        addr,
        config,
        on_bound,
        ready_flag,
        usable_stack_bytes,
    )


def serve_on_runtime[
    P: Proactor,
    L: Layer & Copyable & Deinitable & Send,
](
    mut rt: Runtime[P],
    var app: App,
    var layer: L,
    addr: SockAddr,
    config: ServerConfig = ServerConfig(),
    on_bound: Optional[MutPointer[SockAddr, MutUntrackedOrigin]] = None,
    ready_flag: Optional[MutPointer[Atomic[UInt8], MutUntrackedOrigin]] = None,
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Runs `App` wrapped with a zero-vtable `Layer` stack across all P-core shards of `rt`.
    """
    var make_svc = LayeredMakeService[AppMakeService, L](
        app^.into_make_service(), layer^
    )
    serve_on_runtime(
        rt,
        make_svc,
        addr,
        config,
        on_bound,
        ready_flag,
        usable_stack_bytes,
    )


def serve(
    var app: App,
    addr: SockAddr,
    config: ServerConfig = ServerConfig(),
    runtime_config: RuntimeConfig = RuntimeConfig(),
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Starts a shared-nothing multi-shard HTTP/1.1 + HTTP/2 server for `app`.
    """
    with Runtime[DefaultProactor](runtime_config) as rt:
        serve_on_runtime(
            rt[],
            app^,
            addr,
            config,
            usable_stack_bytes=usable_stack_bytes,
        )


def serve[
    L: Layer & Copyable & Deinitable & Send,
](
    var app: App,
    var layer: L,
    addr: SockAddr,
    config: ServerConfig = ServerConfig(),
    runtime_config: RuntimeConfig = RuntimeConfig(),
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Starts a shared-nothing multi-shard server for `app` wrapped with `layer`.
    """
    with Runtime[DefaultProactor](runtime_config) as rt:
        serve_on_runtime(
            rt[],
            app^,
            layer^,
            addr,
            config,
            usable_stack_bytes=usable_stack_bytes,
        )


def serve_tls(
    var app: App,
    addr: SockAddr,
    var tls_acceptor: TlsAcceptor,
    var config: ServerConfig = ServerConfig(),
    runtime_config: RuntimeConfig = RuntimeConfig(),
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Starts a shared-nothing multi-shard HTTPS (HTTP/1.1 + HTTP/2 ALPN) server.
    """
    var cfg = config^
    cfg.tls_acceptor = Optional(tls_acceptor^)
    serve(
        app^,
        addr,
        cfg,
        runtime_config,
        usable_stack_bytes,
    )


def serve_tls[
    L: Layer & Copyable & Deinitable & Send,
](
    var app: App,
    var layer: L,
    addr: SockAddr,
    var tls_acceptor: TlsAcceptor,
    var config: ServerConfig = ServerConfig(),
    runtime_config: RuntimeConfig = RuntimeConfig(),
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Starts a shared-nothing multi-shard HTTPS server for `app` wrapped with `layer`.
    """
    var cfg = config^
    cfg.tls_acceptor = Optional(tls_acceptor^)
    serve(
        app^,
        layer^,
        addr,
        cfg,
        runtime_config,
        usable_stack_bytes,
    )


def serve_listener[
    I: Io,
    S: Service & Copyable & Deinitable,
](
    mut io: I,
    var listener: TcpListener,
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig = ServerConfig(),
    stop_token: StopToken = StopToken(),
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Serves a single-shard `TcpListener` over any `I: Io` (including `SimProactor`).
    """
    var srv = HttpServer(config.copy())
    srv.serve_listener(
        io,
        listener^,
        svc,
        date_cache,
        WebUpgradeHandler(),
        stop_token,
        usable_stack_bytes,
    )


def serve_tls_listener[
    I: Io,
    S: Service & Copyable & Deinitable,
](
    mut io: I,
    var listener: TlsListener,
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig = ServerConfig(),
    stop_token: StopToken = StopToken(),
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Serves a single-shard `TlsListener` over any `I: Io` (including `SimProactor`).
    """
    var srv = HttpServer(config.copy())
    srv.serve_tls_listener(
        io,
        listener^,
        svc,
        date_cache,
        WebUpgradeHandler(),
        stop_token,
        usable_stack_bytes,
    )
