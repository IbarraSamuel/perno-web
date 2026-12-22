"""Phase 4 verification suite for `perno-web`.

Covers:
  1. Multi-shard `RequestIdLayer` uniqueness, deterministic DST seeding, & `|` (`StackLayer`) composition
  2. `on_shard_shutdown` graceful drain of active `Sse`, `ServeDir`, & streaming `CompressionLayer` tasks
  3. `WebSocket.close()` bounded timeout on silent peer (`SimProactor` virtual clock), `recv_with`, & preserved `req.headers`/`req.extensions` upgrade handoff
  4. Async `ServeDir` virtual symlinks (`SimProactor.create_virtual_symlink`), TOCTOU-free `openat`/`O_NOFOLLOW`, & `ServeFile.sendfile_to`
  5. Streaming compression over `Body.Stream` (gzip + deflate + `ServeDir` + `text/event-stream` bypass + early abort)
  6. Live TLS `.reload()` & `.rotate_ticket_keys_random()` via `TlsReloadHandle` + mTLS `ConnInfo` typed accessors
"""

from std.collections import List, Span
from std.memory import MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    Duration,
    FiberIo,
    IoGroup,
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    sim_run,
)
from perno.bytes import Bytes, BytesMut
from perno.service import LayeredMakeService, Service
from perno.spi import (
    CoreShard,
    EagerIo,
    FiberExecutor,
    File,
    Io,
    OpenOptions,
    ProactorConfig,
    Send,
    SimProactor,
    create_dir,
)
from perno_tls import (
    CertKeyPair,
    ClientAuthMode,
    MaybeTlsStream,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsListener,
    TlsProtocolPreset,
    TlsServerConfig,
    TlsVersion,
)
from perno_http import (
    Body,
    BodyStream,
    ClientConnection,
    DateCache,
    HeaderId,
    HeaderMap,
    HttpServer,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    UpgradeHandler,
    UpgradedIo,
)
from perno_ws import WsErrorCode
from perno_web import (
    App,
    CompressionLayer,
    ConnInfo,
    Extension,
    RequestId,
    RequestIdLayer,
    Router,
    SecurityHeadersLayer,
    ServeDir,
    ServeFile,
    Sse,
    SseEvent,
    SseSender,
    State,
    TimeoutLayer,
    WebContext,
    WebErrorCode,
    WebSocket,
    WebSocketUpgrade,
    WsCloseCode,
    WsConfig,
    serve,
    serve_tls,
)
from perno_web.spi import (
    DecompressionLimits,
    GzipDecoder,
    TlsReloadHandle,
    WebIo,
    WebUpgradePayload,
    WebUpgradeSlot,
    ZlibDecoder,
    serve_listener,
    serve_tls_listener,
    text_response,
)
from tests.support.test_certs import (
    ALT_CERT_PEM,
    ALT_KEY_PEM,
    CA_CERT_PEM,
    CLIENT_CERT_PEM,
    CLIENT_KEY_PEM,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
)


def _set_sim_wall_secs(mut io: FiberIo[SimProactor], target_secs: Int64):
    var p = io.proactor_ptr()
    var cur = p[].wall_now_ns()
    p[].set_wall_clock_skew_ns(target_secs * Int64(1_000_000_000) - cur)


def _ok_text() -> StaticString:
    return "ok"


# ===-----------------------------------------------------------------------===#
# 1. Multi-Shard RequestIdLayer Uniqueness, DST Determinism & `|` Composition
# ===-----------------------------------------------------------------------===#


def _run_req_id_seed(seed: UInt64) raises -> Tuple[Bytes, Bytes]:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Tuple[Bytes, Bytes]:
        var app = App()
        app.get("/ping", _ok_text)
        var stack = (
            RequestIdLayer(insert_extension=True)
            | SecurityHeadersLayer()
            | CompressionLayer(min_compress_bytes=1024)
        )
        var mk = LayeredMakeService(app^.into_make_service(), stack^)
        var svc0 = mk.make_service(0)
        var svc1 = mk.make_service(1)

        var r0 = svc0.call(io, Request.get("/ping"), StopToken())
        var r1 = svc1.call(io, Request.get("/ping"), StopToken())
        assert_equal(r0.status, StatusCode.OK)
        assert_equal(r1.status, StatusCode.OK)
        assert_equal(
            r0.header(HeaderId.X_CONTENT_TYPE_OPTIONS).value(),
            Bytes.from_static("nosniff"),
        )
        var id0 = r0.header(HeaderId.X_REQUEST_ID).value().copy()
        var id1 = r1.header(HeaderId.X_REQUEST_ID).value().copy()
        mk.on_shard_shutdown(io, svc0)
        mk.on_shard_shutdown(io, svc1)
        return (id0^, id1^)

    var res = sim_run(_entry, seed=seed, strict_fds=True)
    return (res.value[0].copy(), res.value[1].copy())


def test_multishard_request_id_uniqueness_and_dst_determinism() raises:
    var id0_a, id1_a = _run_req_id_seed(101)
    var id0_b, id1_b = _run_req_id_seed(101)
    var id0_c, _ = _run_req_id_seed(202)

    # Shard 0 and Shard 1 MUST generate distinct IDs even on request #1.
    assert_true(id0_a != id1_a)
    assert_equal(len(id0_a), 32)
    assert_equal(len(id1_a), 32)
    # Determinism under SimProactor DST: identical seed -> identical IDs.
    assert_equal(id0_a, id0_b)
    assert_equal(id1_a, id1_b)
    # Different seed -> different random epoch salt -> different IDs.
    assert_true(id0_a != id0_c)


# ===-----------------------------------------------------------------------===#
# 2. on_shard_shutdown Graceful Drain of Active SSE, ServeDir, & Compression
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _ShutdownFlagState(Copyable, Deinitable, Movable, Send):
    var exited_ptr: MutPointer[Bool, MutUnsafeUntrackedOrigin]


def _sse_long_lived(mut ctx: WebContext[WebIo]) raises -> Response:
    var st = State[_ShutdownFlagState].from_request_parts(ctx.parts)
    var exited_ptr = st.get().exited_ptr

    def _produce(mut wio: WebIo, mut tx: SseSender) raises {var exited_ptr}:
        try:
            # Fill bounded channel so producer blocks on backpressure until shard shutdown cancels it.
            var i = 0
            while not tx.is_closed():
                tx.send(wio, SseEvent().data(String("tick-", i)))
                i += 1
        except:
            pass
        exited_ptr[] = True

    return Sse.spawn_ctx(ctx, _produce, capacity=2).into_response()


def test_on_shard_shutdown_drains_sse_servedir_and_streaming_compression() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        create_dir(io, "/srv")
        var payload = BytesMut(capacity=48 * 1024)
        for _ in range(48 * 1024 // 32):
            payload.extend("perno-web-phase4-shutdown-drain!".as_bytes())
        var f = File.open_async(io, "/srv/big.txt", OpenOptions.write_create())
        with f^.closing(io) as fh:
            _ = fh.write_all_at(io, Int64(0), payload.as_span())

        var sse_exited = False
        var app = App()
        app.with_state(
            _ShutdownFlagState(
                Pointer(to=sse_exited).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            )
        )
        app.get_ctx("/events", _sse_long_lived)
        ServeDir("/srv", stream_threshold=4096, chunk_size=4096).mount(
            app.router, "/static"
        )

        var stack = (
            RequestIdLayer()
            | CompressionLayer(min_compress_bytes=64)
            | SecurityHeadersLayer()
            | TimeoutLayer(Duration.secs(5))
        )
        var mk = LayeredMakeService(app^.into_make_service(), stack^)
        var svc = mk.make_service(0)

        # Open an active SSE stream and keep its consumer Body open.
        var sse_resp = svc.call(io, Request.get("/events"), StopToken())
        assert_equal(sse_resp.status, StatusCode.OK)
        assert_true(sse_resp.body.is_stream())

        # Open an active streaming gzip-compressed ServeDir response and read 1 chunk.
        var file_req = (
            Request.builder()
            .uri("/static/big.txt")
            .header(HeaderId.ACCEPT_ENCODING, "gzip")
            .build()
        )
        var file_resp = svc.call(io, file_req^, StopToken())
        assert_equal(file_resp.status, StatusCode.OK)
        assert_equal(
            file_resp.header(HeaderId.CONTENT_ENCODING).value(),
            Bytes.from_static("gzip"),
        )
        assert_true(file_resp.body.is_stream())

        # Let producers start running and fill initial channel items.
        io.io_sleep_ns(UInt64(10_000_000))
        assert_false(sse_exited)

        # Graceful shard shutdown MUST cancel & drain SSE, ServeDir, AND streaming compression!
        mk.on_shard_shutdown(io, svc)
        assert_true(sse_exited)

        sse_resp.take_body().abort()
        file_resp.take_body().abort()
        return True

    var res = sim_run(_entry, seed=77, strict_fds=True)
    assert_true(res.value)


# ===-----------------------------------------------------------------------===#
# 3. WebSocket.close() Bounded Timeout on Silent Peer + Preserved req.extensions
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _WsProbeState(Copyable, Deinitable, Movable, Send):
    var close_elapsed_ns: MutPointer[UInt64, MutUnsafeUntrackedOrigin]
    var recv_timed_out: MutPointer[Bool, MutUnsafeUntrackedOrigin]
    var seen_req_id_in_upgrade: MutPointer[Bool, MutUnsafeUntrackedOrigin]
    var seen_hdr_in_upgrade: MutPointer[Bool, MutUnsafeUntrackedOrigin]


struct _ProbingUpgradeHandler(Copyable, Deinitable, Movable, UpgradeHandler):
    var seen_req_id: MutPointer[Bool, MutUnsafeUntrackedOrigin]
    var seen_hdr: MutPointer[Bool, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        seen_req_id: MutPointer[Bool, MutUnsafeUntrackedOrigin],
        seen_hdr: MutPointer[Bool, MutUnsafeUntrackedOrigin],
    ):
        self.seen_req_id = seen_req_id
        self.seen_hdr = seen_hdr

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
        # Verify perno-http preserved req.headers & req.extensions and NO resp.extensions smuggling!
        assert_false(Bool(resp.extensions.get[WebUpgradePayload]()))
        if case .some(v) = req.headers.get("x-ws-probe"):
            if v == Bytes.from_static("preserved-ok"):
                self.seen_hdr[] = True
        if Bool(req.extensions.get[RequestId]()):
            self.seen_req_id[] = True
        var slot_opt = req.extensions.remove[WebUpgradeSlot]()
        assert_true(Bool(slot_opt))
        var slot = slot_opt.unsafe_take()
        var p_opt = slot.take()
        assert_true(Bool(p_opt))
        p_opt.unsafe_take().invoke(io, upgraded^, req^, resp^, stop_token)


def _on_ws_silent_close(
    mut wio: WebIo, var sock: WebSocket, var st: _WsProbeState
) raises:
    var t0 = wio.io_now_ns()
    sock^.close(wio, WsCloseCode.NORMAL, "bye-silent-peer")
    var t1 = wio.io_now_ns()
    st.close_elapsed_ns[] = t1 - t0


def _ws_silent_close_route(
    var st: State[_WsProbeState], var ws: WebSocketUpgrade
) -> Response:
    var cfg = WsConfig(close_timeout=Duration.ms(250))
    return ws^.with_config(cfg).on_upgrade(st.get().copy(), _on_ws_silent_close)


def _on_ws_recv_timeout(
    mut wio: WebIo, var sock: WebSocket, var st: _WsProbeState
) raises:
    try:
        _ = sock.recv_with(wio, timeout=Duration.ms(120))
    except err:
        if err.code == WsErrorCode.TIMEOUT:
            st.recv_timed_out[] = True
    sock^.close(wio)


def _ws_recv_timeout_route(
    var st: State[_WsProbeState], var ws: WebSocketUpgrade
) -> Response:
    var cfg = WsConfig(close_timeout=Duration.ms(50))
    return ws^.with_config(cfg).on_upgrade(st.get().copy(), _on_ws_recv_timeout)


struct _WsSrvArg[S: Copyable & Deinitable & Service](Deinitable, Movable):
    var listener: TcpListener
    var svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var uh: _ProbingUpgradeHandler
    var tok: StopToken

    def __init__(
        out self,
        var listener: TcpListener,
        svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        uh: _ProbingUpgradeHandler,
        tok: StopToken,
    ):
        self.listener = listener^
        self.svc = svc
        self.dc = dc
        self.uh = uh.copy()
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _run_ws_srv[
    S: Copyable & Deinitable & Service
](mut io: FiberIo[SimProactor], var a: _WsSrvArg[S]) raises:
    var svcp = a.svc
    var dcp = a.dc
    var uh = a.uh.copy()
    var tok = a.tok.copy()
    var srv = HttpServer(ServerConfig())
    srv.serve_listener(
        io,
        a^.into_listener(),
        svcp[],
        dcp[],
        uh^,
        tok,
        usable_stack_bytes=256 * 1024,
    )


def _raw_ws_handshake_silent_peer(
    mut io: FiberIo[SimProactor], addr: SockAddr, path: String, hold_ms: Int
) raises:
    var cli = TcpStream.connect(io, addr)
    with cli^.closing(io) as s:
        var req = String(
            "GET ",
            path,
            (
                " HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "X-Ws-Probe: preserved-ok\r\n\r\n"
            ),
        )
        _ = s[].send_all(io, req.as_bytes())
        var buf = List[UInt8]()
        buf.resize(1024, UInt8(0))
        var n = s[].recv(io, Span(buf))
        assert_true(n > 0)
        var head = String(
            unsafe_from_utf8=Span(buf).unsafe_subspan(offset=0, length=n)
        )
        assert_true("101 Switching Protocols" in head)
        # Hold socket open silently without replying to server CLOSE frame!
        io.io_sleep_ns(UInt64(hold_ms) * UInt64(1_000_000))


def test_ws_close_bounded_timeout_and_preserved_upgrade_extensions() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var close_elapsed_ns: UInt64 = 0
        var recv_timed_out = False
        var seen_req_id = False
        var seen_hdr = False

        var app = App()
        app.with_state(
            _WsProbeState(
                Pointer(to=close_elapsed_ns).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=recv_timed_out).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=seen_req_id).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=seen_hdr).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
            )
        )
        app.get("/ws-silent", _ws_silent_close_route)
        app.get("/ws-recv-timeout", _ws_recv_timeout_route)

        var svc = app^.into_service() | RequestIdLayer(insert_extension=True)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()

        var ss = StopSource()
        var tok = ss.token()
        var grp = IoGroup.for_io(io)
        var uh = _ProbingUpgradeHandler(
            Pointer(to=seen_req_id).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            Pointer(to=seen_hdr).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )
        grp.spawn(
            io,
            _WsSrvArg(
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                uh,
                tok,
            ),
            _run_ws_srv[type_of(svc)],
            usable_stack_bytes=256 * 1024,
        )

        try:
            # 1. Peer holds socket open silently for 1500ms; server close(timeout=250ms) MUST bound at ~250ms!
            _raw_ws_handshake_silent_peer(io, addr, "/ws-silent", 1500)
            assert_true(seen_req_id)
            assert_true(seen_hdr)
            assert_true(close_elapsed_ns >= UInt64(200_000_000))
            assert_true(close_elapsed_ns < UInt64(700_000_000))

            # 2. Peer stays silent for 500ms; server recv_with(timeout=120ms) MUST raise TIMEOUT!
            _raw_ws_handshake_silent_peer(io, addr, "/ws-recv-timeout", 500)
            assert_true(recv_timed_out)
        except err:
            _ = ss.request_stop(io.worker())
            _ = grp^.wait_all(io)
            _ = tok^
            _ = svc^
            _ = dc^
            raise err^

        _ = ss.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = svc^
        _ = dc^
        return True

    var res = sim_run(_entry, seed=314, strict_fds=True)
    assert_true(res.value)


# ===-----------------------------------------------------------------------===#
# 4. Async ServeDir Virtual Symlinks + TOCTOU-Free openat + ServeFile.sendfile_to
# ===-----------------------------------------------------------------------===#


def test_async_servedir_virtual_symlinks_and_sendfile_to() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        create_dir(io, "/vfs")
        create_dir(io, "/vfs/root")
        create_dir(io, "/vfs/root/sub")
        create_dir(io, "/vfs/outside")

        var f1 = File.open_async(
            io, "/vfs/root/sub/hello.txt", OpenOptions.write_create()
        )
        with f1^.closing(io) as fh1:
            _ = fh1.write_all_at(io, Int64(0), "hello-virtual-vfs".as_bytes())

        var f2 = File.open_async(
            io, "/vfs/outside/secret.txt", OpenOptions.write_create()
        )
        with f2^.closing(io) as fh2:
            _ = fh2.write_all_at(io, Int64(0), "TOP-SECRET".as_bytes())

        # Deterministic SimProactor virtual symlinks (inside-root, file-escape, dir-escape).
        io.proactor_ptr()[].create_virtual_symlink(
            "/vfs/root/link_in.txt", "/vfs/root/sub/hello.txt"
        )
        io.proactor_ptr()[].create_virtual_symlink(
            "/vfs/root/link_out.txt", "/vfs/outside/secret.txt"
        )
        io.proactor_ptr()[].create_virtual_symlink(
            "/vfs/root/dir_out", "/vfs/outside"
        )

        # Mode A: follow_symlinks=False (TOCTOU-free dirfd openat + O_NOFOLLOW)
        var strict_dir = ServeDir("/vfs/root", follow_symlinks=False)
        var r_ok = strict_dir.call(
            io, Request.get("/sub/hello.txt"), StopToken()
        )
        assert_equal(r_ok.status, StatusCode.OK)
        assert_equal(
            r_ok.take_body().collect(io), Bytes.from_static("hello-virtual-vfs")
        )
        assert_equal(
            strict_dir.call(
                io, Request.get("/link_in.txt"), StopToken()
            ).status,
            StatusCode.FORBIDDEN,
        )
        assert_equal(
            strict_dir.call(
                io, Request.get("/link_out.txt"), StopToken()
            ).status,
            StatusCode.FORBIDDEN,
        )
        assert_equal(
            strict_dir.call(
                io, Request.get("/dir_out/secret.txt"), StopToken()
            ).status,
            StatusCode.FORBIDDEN,
        )

        # Mode B: follow_symlinks=False, hide_symlinks=True -> 404
        var hidden_dir = ServeDir(
            "/vfs/root", follow_symlinks=False, hide_symlinks=True
        )
        assert_equal(
            hidden_dir.call(
                io, Request.get("/link_in.txt"), StopToken()
            ).status,
            StatusCode.NOT_FOUND,
        )
        assert_equal(
            hidden_dir.call(
                io, Request.get("/dir_out/secret.txt"), StopToken()
            ).status,
            StatusCode.NOT_FOUND,
        )

        # Mode C: follow_symlinks=True -> async canonicalize(io, ...) allows in-root, blocks escapes!
        var follow_dir = ServeDir("/vfs/root", follow_symlinks=True)
        var r_in = follow_dir.call(io, Request.get("/link_in.txt"), StopToken())
        assert_equal(r_in.status, StatusCode.OK)
        assert_equal(
            r_in.take_body().collect(io), Bytes.from_static("hello-virtual-vfs")
        )
        assert_equal(
            follow_dir.call(
                io, Request.get("/link_out.txt"), StopToken()
            ).status,
            StatusCode.FORBIDDEN,
        )
        assert_equal(
            follow_dir.call(
                io, Request.get("/dir_out/secret.txt"), StopToken()
            ).status,
            StatusCode.FORBIDDEN,
        )

        # Mode D: ServeFile.sendfile_to(io, out_fd, offset, count) to connected TCP socket
        var sf_listener = TcpListener.bind(io, SockAddr.loopback(0))
        var sf_addr = sf_listener.local_addr()
        var sf_cli = TcpStream.connect(io, sf_addr)
        var sf_srv = sf_listener.accept(io)
        var sf = ServeFile("/vfs/root/sub/hello.txt")
        var transferred: Int
        with sf_srv^.closing(io) as srv_h:
            transferred = sf.sendfile_to(io, srv_h[].fd, offset=6, count=7)
        assert_equal(transferred, 7)

        var out_buf = List[UInt8]()
        out_buf.resize(7, UInt8(0))
        var got = 0
        with sf_cli^.closing(io) as cli_h:
            while got < 7:
                var n = cli_h[].recv(
                    io, Span(out_buf).unsafe_subspan(offset=got, length=7 - got)
                )
                assert_true(n > 0)
                got += n
        sf_listener^.close(io)
        assert_equal(
            Bytes.copy_from(Span(out_buf)), Bytes.from_static("virtual")
        )
        return True

    var res = sim_run(_entry, seed=555, strict_fds=True)
    assert_true(res.value)


# ===-----------------------------------------------------------------------===#
# 5. Streaming Compression over Body.Stream (gzip + deflate + SSE bypass + abort)
# ===-----------------------------------------------------------------------===#


def _sse_one_shot(mut ctx: WebContext[WebIo]) raises -> Response:
    def _produce(mut wio: WebIo, mut tx: SseSender) raises:
        tx.send(wio, SseEvent().data("stream-event-hello"))

    return Sse.spawn_ctx(ctx, _produce).into_response()


def test_streaming_compression_servedir_sse_bypass_and_early_abort() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        create_dir(io, "/comp")
        var raw = BytesMut(capacity=48 * 1024)
        for _ in range(48 * 1024 // 32):
            raw.extend("perno-web-stream-compress-chunk!".as_bytes())
        var expected = raw^.freeze()
        var f = File.open_async(
            io, "/comp/report.txt", OpenOptions.write_create()
        )
        with f^.closing(io) as fh:
            _ = fh.write_all_at(io, Int64(0), expected.as_span())

        var app = App()
        app.get_ctx("/sse", _sse_one_shot)
        ServeDir("/comp", stream_threshold=4096, chunk_size=4096).mount(
            app.router, "/static"
        )
        var svc = app^.into_service() | CompressionLayer(min_compress_bytes=64)

        var unlim = DecompressionLimits(
            max_compressed_bytes=16 * 1024 * 1024,
            max_decompressed_bytes=16 * 1024 * 1024,
            max_expansion_ratio=0,
            min_ratio_exempt_bytes=4096,
            max_encoding_layers=2,
        )

        # 1. Streaming gzip over ServeDir Body.Stream
        var req_gz = (
            Request.builder()
            .uri("/static/report.txt")
            .header(HeaderId.ACCEPT_ENCODING, "gzip")
            .build()
        )
        var r_gz = svc.call(io, req_gz^, StopToken())
        assert_equal(r_gz.status, StatusCode.OK)
        assert_true(r_gz.body.is_stream())
        assert_equal(
            r_gz.header(HeaderId.CONTENT_ENCODING).value(),
            Bytes.from_static("gzip"),
        )
        assert_false(r_gz.headers.contains(HeaderId.CONTENT_LENGTH))
        assert_true(r_gz.headers.contains(HeaderId.VARY))
        var etag_gz = r_gz.header(HeaderId.ETAG).value().copy()
        assert_true(len(etag_gz) > 2 and etag_gz[0] == UInt8(ord("W")))
        var gz_bytes = r_gz.take_body().collect(io)
        assert_true(len(gz_bytes) < len(expected) // 10)
        assert_equal(GzipDecoder.decode(gz_bytes.as_span(), unlim), expected)

        # 2. Streaming deflate over ServeDir Body.Stream
        var req_def = (
            Request.builder()
            .uri("/static/report.txt")
            .header(HeaderId.ACCEPT_ENCODING, "deflate")
            .build()
        )
        var r_def = svc.call(io, req_def^, StopToken())
        assert_equal(r_def.status, StatusCode.OK)
        assert_true(r_def.body.is_stream())
        assert_equal(
            r_def.header(HeaderId.CONTENT_ENCODING).value(),
            Bytes.from_static("deflate"),
        )
        var def_bytes = r_def.take_body().collect(io)
        assert_true(len(def_bytes) < len(expected) // 10)
        assert_equal(ZlibDecoder.decode(def_bytes.as_span(), unlim), expected)

        # 3. Uncompressed stream still emits Vary: Accept-Encoding and keeps Content-Length
        var r_plain = svc.call(
            io, Request.get("/static/report.txt"), StopToken()
        )
        assert_equal(r_plain.status, StatusCode.OK)
        assert_false(r_plain.headers.contains(HeaderId.CONTENT_ENCODING))
        assert_true(r_plain.headers.contains(HeaderId.VARY))
        assert_equal(
            r_plain.header(HeaderId.CONTENT_LENGTH).value(),
            Bytes.copy_from(String(len(expected)).as_bytes()),
        )
        assert_equal(r_plain.take_body().collect(io), expected)

        # 4. text/event-stream (SSE) is NEVER compressed even with Accept-Encoding: gzip
        var req_sse = (
            Request.builder()
            .uri("/sse")
            .header(HeaderId.ACCEPT_ENCODING, "gzip")
            .build()
        )
        var r_sse = svc.call(io, req_sse^, StopToken())
        assert_equal(r_sse.status, StatusCode.OK)
        assert_false(r_sse.headers.contains(HeaderId.CONTENT_ENCODING))
        var sse_body = r_sse.take_body().collect(io)
        assert_true(
            "stream-event-hello" in String(unsafe_from_utf8=sse_body.as_span())
        )

        # 5. Early client abort after 1 compressed chunk cleans up cleanly (strict_fds=True)
        var req_abort = (
            Request.builder()
            .uri("/static/report.txt")
            .header(HeaderId.ACCEPT_ENCODING, "gzip")
            .build()
        )
        var r_abort = svc.call(io, req_abort^, StopToken())
        var bs_opt = r_abort.body.take_stream()
        var bs = bs_opt.unsafe_take()
        var first_chunk = bs.next_chunk(io)
        assert_true(Bool(first_chunk))
        bs.abort()
        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=909, strict_fds=True)
    assert_true(res.value)

    # Also verify non-concurrent EagerIo streaming compression fallback!
    def _eager_stream_handler() -> Response:
        var chunks = List[Bytes]()
        for _ in range(4):
            chunks.append(
                Bytes.from_static(
                    "eager-stream-chunk-0123456789abcdefghijklmnopqrstuvwxyz!"
                )
            )
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE, Bytes(), Bytes.from_static("text/plain")
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.stream(BodyStream.from_chunks(chunks^)),
        )

    var r = Router()
    r.get("/stream", _eager_stream_handler)
    var esvc = r^.into_service() | CompressionLayer(min_compress_bytes=16)
    var eio = EagerIo()
    var ereq = (
        Request.builder()
        .uri("/stream")
        .header(HeaderId.ACCEPT_ENCODING, "gzip")
        .build()
    )
    var eresp = esvc.call(eio, ereq^, StopToken())
    assert_true(eresp.body.is_stream())
    assert_equal(
        eresp.header(HeaderId.CONTENT_ENCODING).value(),
        Bytes.from_static("gzip"),
    )
    var ebytes = eresp.take_body().collect(eio)
    var decoded = GzipDecoder.decode(ebytes.as_span())
    assert_equal(len(decoded), 4 * 56)


# ===-----------------------------------------------------------------------===#
# 6. Live TLS .reload() + Ticket Key Rotation + mTLS ConnInfo Typed Accessors
# ===-----------------------------------------------------------------------===#


def _mtls_info_handler(ci: ConnInfo) raises -> Response:
    assert_true(ci.is_tls())
    assert_equal(ci.tls_version().value(), TlsVersion.TLS_1_3)
    assert_equal(ci.alpn().value(), String("http/1.1"))
    assert_true(Bool(ci.cipher_name()))
    assert_true(ci.peer_verified())
    var subj = ci.peer_subject().value()
    var iss = ci.peer_issuer().value()
    assert_true(subj.byte_length() > 0)
    assert_true(iss.byte_length() > 0)
    var der_opt = ci.peer_cert_der()
    assert_true(Bool(der_opt) and len(der_opt.value()) > 100)
    var chain = ci.peer_cert_chain_der()
    assert_true(len(chain) >= 1)
    var sni_str = ci.sni().or_else(String("none"))
    return text_response(String("ok|", sni_str, "|", subj))


struct _TlsSrvArg[S: Copyable & Deinitable & Service](Deinitable, Movable):
    var listener: TlsListener
    var svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        var listener: TlsListener,
        svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.listener = listener^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()

    def into_listener(deinit self) -> TlsListener:
        return self.listener^


def _run_tls_srv[
    S: Copyable & Deinitable & Service
](mut io: FiberIo[SimProactor], var a: _TlsSrvArg[S]) raises:
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    serve_tls_listener(
        io,
        a^.into_listener(),
        svcp[],
        dcp[],
        ServerConfig(),
        tok,
        usable_stack_bytes=256 * 1024,
    )


def _make_mtls_server_cfg(
    cert_pem: String, key_pem: StaticString
) raises -> TlsServerConfig:
    var client_ca = RootCertStore.empty()
    _ = client_ca.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var alpn = List[String]()
    alpn.append("http/1.1")
    return TlsServerConfig(
        CertKeyPair.from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes()),
        client_auth=ClientAuthMode.REQUIRED,
        client_ca_store=Optional(client_ca^),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=alpn^,
        ),
    )


def _make_mtls_client_connector() raises -> TlsConnector:
    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var ccert = CertKeyPair.from_pem_bytes(
        CLIENT_CERT_PEM.as_bytes(), CLIENT_KEY_PEM.as_bytes()
    )
    var alpn = List[String]()
    alpn.append("http/1.1")
    var cfg = TlsClientConfig(
        root_store=Optional(roots^),
        client_cert=Optional(ccert^),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=alpn^,
        ),
    )
    return TlsConnector(cfg^)


def test_tls_live_reload_ticket_rotation_and_mtls_conn_info() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + Int64(86400))

        var app = App()
        app.get("/mtls", _mtls_info_handler)
        var svc = app^.into_service()
        var dc = DateCache()

        var acc = TlsAcceptor(
            _make_mtls_server_cfg(server_chain_pem(), SERVER_KEY_PEM)
        )
        var reload_handle = TlsReloadHandle.from_acceptor(acc)
        assert_equal(reload_handle.reload_count(), UInt64(0))
        assert_equal(reload_handle.ticket_rotation_count(), UInt64(0))
        assert_false(reload_handle.has_reloaded())
        var st0 = reload_handle.stats()
        assert_equal(st0.reload_count, UInt64(0))
        assert_equal(st0.ticket_rotation_count, UInt64(0))

        var tcp_l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = tcp_l.local_addr()
        var tls_l = TlsListener(tcp_l^, acc.copy())

        var ss = StopSource()
        var tok = ss.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _TlsSrvArg(
                tls_l^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _run_tls_srv[type_of(svc)],
            usable_stack_bytes=256 * 1024,
        )

        try:
            var connector = _make_mtls_client_connector()

            # 1. Connect before reload using SNI="localhost" (verified against server_chain_pem)
            var tcp1 = TcpStream.connect(io, addr)
            var tls1 = connector.connect(io, tcp1^, String("localhost"))
            var c1 = ClientConnection.handshake_h1(
                io, MaybeTlsStream.tls(tls1^)
            )
            var body1: String
            with c1^.closing(io) as conn1:
                var req1 = (
                    Request.builder()
                    .uri("/mtls")
                    .header(HeaderId.HOST, "localhost")
                    .build()
                )
                var r1 = conn1.send(io, req1^)
                assert_equal(r1.status, StatusCode.OK)
                body1 = String(
                    unsafe_from_utf8=r1.take_body().collect(io).as_span()
                )
            assert_true(body1.startswith("ok|localhost|"))

            # 2. Live TLS hot-reload to ALT_CERT_PEM (CN=api.perno.test) + live ticket key rotation!
            reload_handle.rotate_ticket_keys_random()
            reload_handle.reload(
                _make_mtls_server_cfg(String(ALT_CERT_PEM), ALT_KEY_PEM)
            )
            assert_equal(reload_handle.reload_count(), UInt64(1))
            assert_equal(reload_handle.ticket_rotation_count(), UInt64(1))
            assert_true(reload_handle.has_reloaded())
            var st1 = reload_handle.stats()
            assert_equal(st1.reload_count, UInt64(1))
            assert_equal(st1.ticket_rotation_count, UInt64(1))
            assert_true(st1.ticket_ring_total_keys >= 1)

            # 3. Connect AFTER live reload using SNI="api.perno.test" (strict FULL verification!)
            var tcp2 = TcpStream.connect(io, addr)
            var tls2 = connector.connect(io, tcp2^, String("api.perno.test"))
            var c2 = ClientConnection.handshake_h1(
                io, MaybeTlsStream.tls(tls2^)
            )
            var body2: String
            with c2^.closing(io) as conn2:
                var req2 = (
                    Request.builder()
                    .uri("/mtls")
                    .header(HeaderId.HOST, "api.perno.test")
                    .build()
                )
                var r2 = conn2.send(io, req2^)
                assert_equal(r2.status, StatusCode.OK)
                body2 = String(
                    unsafe_from_utf8=r2.take_body().collect(io).as_span()
                )
            assert_true(body2.startswith("ok|api.perno.test|"))
        except err:
            _ = ss.request_stop(io.worker())
            _ = grp^.wait_all(io)
            _ = tok^
            _ = svc^
            _ = dc^
            raise err^

        _ = ss.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = svc^
        _ = dc^
        return True

    var cfg = ProactorConfig(seed=4242)
    var shard = CoreShard[SimProactor](config=cfg)
    var exec = FiberExecutor(shard)
    var ok = exec.run_fiber(_entry, usable_stack_bytes=256 * 1024)
    deinit(exec^)
    shard.proactor_ref().assert_invariants(strict_fds=True)
    assert_true(ok)


def test_serve_and_serve_tls_signal_handler_default() raises:
    """Verify `serve` and `serve_tls` accept default graceful signal-handler config and custom overrides.
    """
    var default_enabled = RuntimeConfig(enable_signal_handler=True)
    assert_true(default_enabled.enable_signal_handler)
    var custom_disabled = RuntimeConfig(enable_signal_handler=False)
    assert_false(custom_disabled.enable_signal_handler)

    # Compile-check all four Tier-1 `serve` / `serve_tls` overloads with default
    # (`enable_signal_handler=True`) and explicit `runtime_config` overrides.
    var run_blocking = False
    if run_blocking:
        var app1 = App()
        app1.get("/ok", _ok_text)
        serve(app1^, SockAddr.loopback(0))

        var app2 = App()
        app2.get("/ok", _ok_text)
        var layers2 = RequestIdLayer() | SecurityHeadersLayer()
        serve(
            app2^,
            layers2^,
            SockAddr.loopback(0),
            runtime_config=RuntimeConfig(enable_signal_handler=False),
        )

        var acc = TlsAcceptor(
            _make_mtls_server_cfg(server_chain_pem(), SERVER_KEY_PEM)
        )
        var app3 = App()
        app3.get("/ok", _ok_text)
        serve_tls(app3^, SockAddr.loopback(0), acc)

        var app4 = App()
        app4.get("/ok", _ok_text)
        var layers4 = RequestIdLayer() | SecurityHeadersLayer()
        serve_tls(
            app4^,
            layers4^,
            SockAddr.loopback(0),
            acc,
            runtime_config=RuntimeConfig(enable_signal_handler=False),
        )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
