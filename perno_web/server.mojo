"""`perno_web` server facades: `WebUpgradeHandler`, `TlsReloadHandle`, `serve`, `serve_tls`, and `serve_on_runtime`."""

from std.atomic import Atomic
from std.memory import MutPointer
from std.sys import size_of

from perno import Runtime, RuntimeConfig, SockAddr, StopToken, TcpListener
from perno.service import Layer, LayeredMakeService, MakeService, Service
from perno.spi import DefaultProactor, Io, Proactor, Send, Sync
from perno_tls import (
    TicketKey,
    TlsAcceptor,
    TlsError,
    TlsListener,
    TlsServerConfig,
)
from perno_http import (
    DateCache,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    UpgradeHandler,
    UpgradedIo,
)
from perno_http.spi import HTTP_DEFAULT_FIBER_STACK_BYTES
from perno_web.extract import WebUpgradePayload, WebUpgradeSlot
from perno_web.router import App, AppMakeService, RouterService


# ===-----------------------------------------------------------------------===#
# TlsReloadHandle (Atomic Live Cert / SNI / ALPN / OCSP Reload & Ticket Rotation)
# ===-----------------------------------------------------------------------===#


struct TlsReloadStats(
    Copyable,
    Defaultable,
    Equatable,
    Movable,
    Send,
    Sync,
    TrivialRegisterPassable,
    Writable,
):
    """Wait-free snapshot of `TlsReloadHandle` / `TlsAcceptor` reload and ticket-key state.
    """

    var reload_count: UInt64
    var ticket_rotation_count: UInt64
    var ticket_ring_total_keys: Int

    @inline(.always)
    def __init__(out self):
        self.reload_count = UInt64(0)
        self.ticket_rotation_count = UInt64(0)
        self.ticket_ring_total_keys = 0

    @inline(.always)
    def __init__(
        out self,
        reload_count: UInt64,
        ticket_rotation_count: UInt64,
        ticket_ring_total_keys: Int,
    ):
        self.reload_count = reload_count
        self.ticket_rotation_count = ticket_rotation_count
        self.ticket_ring_total_keys = ticket_ring_total_keys

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return (
            self.reload_count == other.reload_count
            and self.ticket_rotation_count == other.ticket_rotation_count
            and self.ticket_ring_total_keys == other.ticket_ring_total_keys
        )

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            "TlsReloadStats(reload_count=",
            self.reload_count,
            ", ticket_rotation_count=",
            self.ticket_rotation_count,
            ", ticket_ring_total_keys=",
            self.ticket_ring_total_keys,
            ")",
        )


struct TlsReloadHandle(Copyable, Deinitable, Movable, Send, Sync):
    """Thread-safe (`Send + Sync + Copyable`) handle for live TLS hot-reload across running shards.

    Shares the exact same wait-free atomic snapshot controller as the
    `TlsAcceptor` passed to `serve_tls` / `serve_tls_on_runtime`, allowing
    background tasks or admin handlers to swap certificates, SNI tables, ALPN,
    mTLS roots, OCSP staples, or session ticket keys without dropping active
    connections.
    """

    var _acceptor: TlsAcceptor

    @inline(.always)
    def __init__(out self, acceptor: TlsAcceptor):
        self._acceptor = acceptor.copy()

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self._acceptor = copy._acceptor.copy()

    @staticmethod
    @inline(.always)
    def from_acceptor(acceptor: TlsAcceptor) -> Self:
        return Self(acceptor)

    @inline(.always)
    def acceptor(self) -> TlsAcceptor:
        """Returns a shared handle to the underlying `TlsAcceptor`."""
        return self._acceptor.copy()

    def reload(self, var config: TlsServerConfig) raises TlsError:
        """Atomically swaps active certs/SNI/ALPN/OCSP while preserving `TicketKeyRing`.
        """
        self._acceptor.reload(config^)

    def rotate_ticket_keys(self, var new_primary: TicketKey) raises TlsError:
        """Rotates session ticket keys while preserving active certs, SNI, ALPN, mTLS, and OCSP.
        """
        self._acceptor.rotate_ticket_keys(new_primary^)

    def rotate_ticket_keys_random(self) raises TlsError:
        """Generates a fresh cryptographic `TicketKey` and rotates it as primary.
        """
        self._acceptor.rotate_ticket_keys_random()

    @inline(.always)
    def ticket_ring_total_keys(self) -> Int:
        return self._acceptor.ticket_ring_total_keys()

    @inline(.always)
    def reload_count(self) -> UInt64:
        """Returns the number of committed live `reload()` swaps (wait-free)."""
        return self._acceptor.reload_count()

    @inline(.always)
    def ticket_rotation_count(self) -> UInt64:
        """Returns the number of committed ticket-key rotations (wait-free)."""
        return self._acceptor.ticket_rotation_count()

    @inline(.always)
    def has_reloaded(self) -> Bool:
        """Returns `True` if at least one live certificate/config reload has committed.
        """
        return self._acceptor.reload_count() > UInt64(0)

    @inline(.always)
    def stats(self) -> TlsReloadStats:
        """Returns a wait-free `TlsReloadStats` introspection snapshot."""
        return TlsReloadStats(
            reload_count=self._acceptor.reload_count(),
            ticket_rotation_count=self._acceptor.ticket_rotation_count(),
            ticket_ring_total_keys=self._acceptor.ticket_ring_total_keys(),
        )


# ===-----------------------------------------------------------------------===#
# WebUpgradeHandler (Dispatches WebUpgradePayload From Preserved req.extensions)
# ===-----------------------------------------------------------------------===#


struct WebUpgradeHandler(
    Copyable, Defaultable, Deinitable, Movable, Send, UpgradeHandler
):
    """`UpgradeHandler` extracting `WebUpgradePayload` from preserved `req.extensions`.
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
        var payload_opt = req.extensions.remove[WebUpgradePayload]()
        if payload_opt:
            payload_opt.unsafe_take().invoke(
                io, upgraded^, req^, resp^, stop_token
            )
            return
        var slot_opt = req.extensions.remove[WebUpgradeSlot]()
        if slot_opt:
            var slot = slot_opt.unsafe_take()
            var p_opt = slot.take()
            if p_opt:
                p_opt.unsafe_take().invoke(
                    io, upgraded^, req^, resp^, stop_token
                )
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
    on_bound: Optional[MutPointer[SockAddr, MutUnsafeUntrackedOrigin]] = None,
    ready_flag: Optional[
        MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    ] = None,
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
    on_bound: Optional[MutPointer[SockAddr, MutUnsafeUntrackedOrigin]] = None,
    ready_flag: Optional[
        MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    ] = None,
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
    L: Layer & Copyable & Deinitable & Send & Sync,
](
    mut rt: Runtime[P],
    var app: App,
    var layer: L,
    addr: SockAddr,
    config: ServerConfig = ServerConfig(),
    on_bound: Optional[MutPointer[SockAddr, MutUnsafeUntrackedOrigin]] = None,
    ready_flag: Optional[
        MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    ] = None,
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Runs `App` wrapped with a zero-vtable `Layer` stack (`layer_a | layer_b`) across all P-core shards of `rt`.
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


def serve_tls_on_runtime[
    P: Proactor,
](
    mut rt: Runtime[P],
    var app: App,
    addr: SockAddr,
    tls_acceptor: TlsAcceptor,
    var config: ServerConfig = ServerConfig(),
    on_bound: Optional[MutPointer[SockAddr, MutUnsafeUntrackedOrigin]] = None,
    ready_flag: Optional[
        MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    ] = None,
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Runs HTTPS `App` across all P-core shards of `rt` while keeping `tls_acceptor` live-reloadable.
    """
    var cfg = config^
    cfg.tls_acceptor = Optional(tls_acceptor.copy())
    serve_on_runtime(
        rt,
        app^,
        addr,
        cfg,
        on_bound,
        ready_flag,
        usable_stack_bytes,
    )


def serve_tls_on_runtime[
    P: Proactor,
    L: Layer & Copyable & Deinitable & Send & Sync,
](
    mut rt: Runtime[P],
    var app: App,
    var layer: L,
    addr: SockAddr,
    tls_acceptor: TlsAcceptor,
    var config: ServerConfig = ServerConfig(),
    on_bound: Optional[MutPointer[SockAddr, MutUnsafeUntrackedOrigin]] = None,
    ready_flag: Optional[
        MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    ] = None,
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Runs HTTPS `App` + `Layer` stack across all P-core shards of `rt` while keeping `tls_acceptor` live-reloadable.
    """
    var cfg = config^
    cfg.tls_acceptor = Optional(tls_acceptor.copy())
    serve_on_runtime(
        rt,
        app^,
        layer^,
        addr,
        cfg,
        on_bound,
        ready_flag,
        usable_stack_bytes,
    )


def serve(
    var app: App,
    addr: SockAddr,
    config: ServerConfig = ServerConfig(),
    runtime_config: RuntimeConfig = RuntimeConfig(enable_signal_handler=True),
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Starts a shared-nothing multi-shard HTTP/1.1 + HTTP/2 server for `app`.

    Enables graceful `SIGINT`/`SIGTERM` shutdown drain by default via
    `RuntimeConfig(enable_signal_handler=True)`. Pass a custom
    `runtime_config=RuntimeConfig(enable_signal_handler=False)` to manage
    signals externally.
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
    L: Layer & Copyable & Deinitable & Send & Sync,
](
    var app: App,
    var layer: L,
    addr: SockAddr,
    config: ServerConfig = ServerConfig(),
    runtime_config: RuntimeConfig = RuntimeConfig(enable_signal_handler=True),
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Starts a shared-nothing multi-shard server for `app` wrapped with `layer`.

    Enables graceful `SIGINT`/`SIGTERM` shutdown drain by default via
    `RuntimeConfig(enable_signal_handler=True)`. Pass a custom
    `runtime_config=RuntimeConfig(enable_signal_handler=False)` to manage
    signals externally.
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
    tls_acceptor: TlsAcceptor,
    var config: ServerConfig = ServerConfig(),
    runtime_config: RuntimeConfig = RuntimeConfig(enable_signal_handler=True),
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Starts a shared-nothing multi-shard HTTPS (HTTP/1.1 + HTTP/2 ALPN) server.

    Borrows `tls_acceptor` (sharing its atomic snapshot box) so callers can hold
    a `TlsReloadHandle` / `TlsAcceptor` to call `.reload(...)` or
    `.rotate_ticket_keys_random()` live while serving. Enables graceful
    `SIGINT`/`SIGTERM` shutdown drain by default via
    `RuntimeConfig(enable_signal_handler=True)`.
    """
    var cfg = config^
    cfg.tls_acceptor = Optional(tls_acceptor.copy())
    serve(
        app^,
        addr,
        cfg,
        runtime_config,
        usable_stack_bytes,
    )


def serve_tls[
    L: Layer & Copyable & Deinitable & Send & Sync,
](
    var app: App,
    var layer: L,
    addr: SockAddr,
    tls_acceptor: TlsAcceptor,
    var config: ServerConfig = ServerConfig(),
    runtime_config: RuntimeConfig = RuntimeConfig(enable_signal_handler=True),
    usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
) raises:
    """Starts a shared-nothing multi-shard HTTPS server for `app` wrapped with `layer`.

    Enables graceful `SIGINT`/`SIGTERM` shutdown drain by default via
    `RuntimeConfig(enable_signal_handler=True)`.
    """
    var cfg = config^
    cfg.tls_acceptor = Optional(tls_acceptor.copy())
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
