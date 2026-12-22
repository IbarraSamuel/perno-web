"""Standalone Tier-1 `serve()` & `serve_tls()` example with routes, JSON, and `|` middleware.

Modes:
  - Default (no args, used by `pixi run test-examples`): runs a non-blocking
    loopback end-to-end verification of both the HTTP and HTTPS server stacks
    with the exact same routes, `|` middleware, and TLS configuration, then
    exits cleanly.
  - `--serve-http [port]` (default 8080): starts a live multi-shard HTTP/1.1 +
    HTTP/2 server via Tier-1 `serve(...)` (graceful `SIGINT`/`SIGTERM` shutdown
    enabled by default).
  - `--serve-tls [port]` (default 8443): starts a live multi-shard HTTPS server
    via Tier-1 `serve_tls(...)` using the loopback demo certificate below.

NOTE: The embedded EC P-256 certificates below are for **loopback demo only —
do not use in production**.
"""

from std.collections import List
from std.memory import MutPointer, Pointer
from std.sys.arg import argv
from std.testing import assert_equal, assert_true

from perno import (
    FiberIo,
    IoGroup,
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    run,
)
from perno.service import Service
from perno.spi import DefaultProactor
from perno_http import (
    ClientConnection,
    DateCache,
    HeaderId,
    Request,
    ServerConfig,
    StatusCode,
)
from perno_tls import (
    CertKeyPair,
    MaybeTlsStream,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsListener,
    TlsProtocolPreset,
    TlsServerConfig,
)
from perno_web import (
    App,
    Json,
    Path,
    RequestIdLayer,
    SecurityHeadersLayer,
    serve,
    serve_tls,
)
from perno_web.spi import serve_listener, serve_tls_listener

# Loopback demo only — self-signed EC P-256 chain (CN=localhost, valid 2020-2040).
# Do NOT use these demo certificates or private keys in production!
comptime _DEMO_CA_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIBjjCCATOgAwIBAgICA+kwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g
VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowHTEb
MBkGA1UEAwwSUGVybm8gVGVzdCBSb290IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEmN/n03q/e50yAAvWdWwYmONPvS6PI3oQ8bmVwOUeMsjStcPJuU6TxYib
m5Tv7XOD5KVOBcXhVZmJW4pCigA9F6NjMGEwHQYDVR0OBBYEFLKWTilI2zCeh+4v
KC8cx97lOMCfMB8GA1UdIwQYMBaAFLKWTilI2zCeh+4vKC8cx97lOMCfMA8GA1Ud
EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGGMAoGCCqGSM49BAMCA0kAMEYCIQC/
kiQpReUby/DLqaSns9ifE89VrJKd3xFSWMcJlRFrPgIhAJylSqV0p+7Nyvt4PiKI
ZJ8iOwDs6Tx+9gpBXO+dbBOJ
-----END CERTIFICATE-----
"""

comptime _DEMO_INTERMEDIATE_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIBmTCCAT6gAwIBAgICB9EwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g
VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowJTEj
MCEGA1UEAwwaUGVybm8gVGVzdCBJbnRlcm1lZGlhdGUgQ0EwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARPD3fdkt8A8AdR0EswAa9PCJAU/zecnBauhS78DTZkIsT8
kiZkaPt3WCcehNtlnprryszaPMiqATcjsUKAwFy+o2YwZDAdBgNVHQ4EFgQUbkDv
+Yuy3AjpLP4cD+Tyw9tp8q0wHwYDVR0jBBgwFoAUspZOKUjbMJ6H7i8oLxzH3uU4
wJ8wEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAYYwCgYIKoZIzj0E
AwIDSQAwRgIhALeWkuOM3Pldp481QeK71QHMRoubNqi18YdqkbRJP0PVAiEA0y3w
zT81Zn5s5IyYcGM4d9TnUiSiLdcwxbtJFUS+e3Q=
-----END CERTIFICATE-----
"""

comptime _DEMO_SERVER_LEAF_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIB2DCCAX6gAwIBAgICC7kwCgYIKoZIzj0EAwIwJTEjMCEGA1UEAwwaUGVybm8g
VGVzdCBJbnRlcm1lZGlhdGUgQ0EwHhcNMjAwMTAxMDAwMDAwWhcNNDAwMTAxMDAw
MDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMB
BwNCAASTECC7JUfypoua6ONKpbEiE2PodTQdnL9TI3IpC8ImOVyGh3JeKCwpfudf
BtshAzX1QJeGzqY5Bd8K7ehbq5l6o4GuMIGrMB0GA1UdDgQWBBQ963qI0o4MpTFU
8mHiaw/WGnuRKDAfBgNVHSMEGDAWgBRuQO/5i7LcCOks/hwP5PLD22nyrTAJBgNV
HRMEAjAAMA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATA5BgNV
HREEMjAwgglsb2NhbGhvc3SCC2V4YW1wbGUuY29thwR/AAABhxAAAAAAAAAAAAAA
AAAAAAABMAoGCCqGSM49BAMCA0gAMEUCIHKUyA8fYakRPTDuwr6LmQlO70I3Xkdk
BMwtK/Xty805AiEAm7ypfbRaWj5siUBEvP9hTnSim8yUyJTvR/e7KwIaoPA=
-----END CERTIFICATE-----
"""

comptime _DEMO_SERVER_KEY_PEM: StaticString = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIFNYPXwcBruEiiuQlrRmlaRsJz9/mJY3klTVWrBmb+W4oAoGCCqGSM49
AwEHoUQDQgAEkxAguyVH8qaLmujjSqWxIhNj6HU0HZy/UyNyKQvCJjlchodyXigs
KX7nXwbbIQM19UCXhs6mOQXfCu3oW6uZeg==
-----END EC PRIVATE KEY-----
"""


@fieldwise_init
struct Item(Deinitable, Movable):
    var id: Int
    var ok: Bool


def _health() -> StaticString:
    return "ok"


def _get_item(var id: Path[Int]) -> Json[Item]:
    return Json(Item(id.value, True))


def _build_app() raises -> App:
    var app = App()
    app.get("/health", _health)
    app.get("/items/{id}", _get_item)
    return app^


def _build_tls_acceptor() raises -> TlsAcceptor:
    var chain_pem = String(_DEMO_SERVER_LEAF_CERT_PEM) + String(
        _DEMO_INTERMEDIATE_CERT_PEM
    )
    var alpn = List[String]()
    alpn.append("h2")
    alpn.append("http/1.1")
    var cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(
            chain_pem.as_bytes(), _DEMO_SERVER_KEY_PEM.as_bytes()
        ),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=alpn^,
        ),
    )
    return TlsAcceptor(cfg^)


def _build_tls_connector() raises -> TlsConnector:
    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(_DEMO_CA_CERT_PEM.as_bytes())
    var alpn = List[String]()
    alpn.append("http/1.1")
    var cfg = TlsClientConfig(
        root_store=Optional(roots^),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=alpn^,
        ),
    )
    return TlsConnector(cfg^)


def _run_http_server(port: UInt16) raises:
    var app = _build_app()
    var layers = RequestIdLayer() | SecurityHeadersLayer()
    # Tier-1 `serve()` enables graceful SIGINT/SIGTERM shutdown by default
    # (`RuntimeConfig(enable_signal_handler=True)`).
    serve(app^, layers^, SockAddr.loopback(port))


def _run_tls_server(port: UInt16) raises:
    var app = _build_app()
    var layers = RequestIdLayer() | SecurityHeadersLayer()
    var acceptor = _build_tls_acceptor()
    # Tier-1 `serve_tls()` also enables graceful SIGINT/SIGTERM shutdown by default;
    # pass `runtime_config=RuntimeConfig(enable_signal_handler=False)` to opt out.
    serve_tls(
        app^,
        layers^,
        SockAddr.loopback(port),
        acceptor,
        runtime_config=RuntimeConfig(enable_signal_handler=True),
    )


struct _HttpSrvArg[S: Copyable & Deinitable & Service](Deinitable, Movable):
    var listener: TcpListener
    var svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        var listener: TcpListener,
        svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.listener = listener^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _serve_http_task[
    S: Copyable & Deinitable & Service,
](mut io: FiberIo[DefaultProactor], var a: _HttpSrvArg[S]) raises:
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    serve_listener(
        io,
        a^.into_listener(),
        svcp[],
        dcp[],
        ServerConfig(),
        tok,
        usable_stack_bytes=256 * 1024,
    )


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


def _serve_tls_task[
    S: Copyable & Deinitable & Service,
](mut io: FiberIo[DefaultProactor], var a: _TlsSrvArg[S]) raises:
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


def _verify_self_contained_roundtrip() raises:
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        # 1. Live HTTP loopback round-trip with identical app + `|` middleware
        var http_svc = (
            _build_app().into_service()
            | RequestIdLayer()
            | SecurityHeadersLayer()
        )
        var http_dc = DateCache()
        var http_l = TcpListener.bind(io, SockAddr.loopback(0))
        var http_addr = http_l.local_addr()
        var http_stop = StopSource()
        var grp1 = IoGroup.for_io(io)
        grp1.spawn(
            io,
            _HttpSrvArg(
                http_l^,
                Pointer(to=http_svc).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=http_dc).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                http_stop.token(),
            ),
            _serve_http_task[type_of(http_svc)],
            usable_stack_bytes=256 * 1024,
        )

        var tcp1 = TcpStream.connect(io, http_addr)
        var c1 = ClientConnection.handshake_h1(
            io, MaybeTlsStream[TcpStream].plain(tcp1^)
        )
        with c1^.closing(io) as cli:
            var req = (
                Request.builder()
                .uri("/items/42")
                .header(HeaderId.HOST, "localhost")
                .build()
            )
            var resp = cli.send(io, req^)
            assert_equal(resp.status, StatusCode.OK)
            assert_true(Bool(resp.header(HeaderId.X_REQUEST_ID)))
            assert_equal(
                String(
                    unsafe_from_utf8=resp.header(
                        HeaderId.X_CONTENT_TYPE_OPTIONS
                    )
                    .value()
                    .as_span()
                ),
                "nosniff",
            )
            var body = resp.take_body().collect(io)
            assert_equal(
                String(unsafe_from_utf8=body.as_span()),
                '{"id":42,"ok":true}',
            )

        _ = http_stop.request_stop(io.worker())
        _ = grp1^.wait_all(io)
        http_svc.on_shard_shutdown(io)
        _ = http_svc^
        _ = http_dc^

        # 2. Live HTTPS TLS 1.3 loopback round-trip with identical app + `|` middleware
        var tls_svc = (
            _build_app().into_service()
            | RequestIdLayer()
            | SecurityHeadersLayer()
        )
        var tls_dc = DateCache()
        var acceptor = _build_tls_acceptor()
        var tcp_l = TcpListener.bind(io, SockAddr.loopback(0))
        var tls_addr = tcp_l.local_addr()
        var tls_l = TlsListener(tcp_l^, acceptor.copy())
        var tls_stop = StopSource()
        var grp2 = IoGroup.for_io(io)
        grp2.spawn(
            io,
            _TlsSrvArg(
                tls_l^,
                Pointer(to=tls_svc).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=tls_dc).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                tls_stop.token(),
            ),
            _serve_tls_task[type_of(tls_svc)],
            usable_stack_bytes=256 * 1024,
        )

        var connector = _build_tls_connector()
        var tcp2 = TcpStream.connect(io, tls_addr)
        var tls2 = connector.connect(io, tcp2^, String("localhost"))
        var c2 = ClientConnection.handshake_h1(io, MaybeTlsStream.tls(tls2^))
        with c2^.closing(io) as cli2:
            var req2 = (
                Request.builder()
                .uri("/health")
                .header(HeaderId.HOST, "localhost")
                .build()
            )
            var resp2 = cli2.send(io, req2^)
            assert_equal(resp2.status, StatusCode.OK)
            assert_true(Bool(resp2.header(HeaderId.X_REQUEST_ID)))
            var body2 = resp2.take_body().collect(io)
            assert_equal(String(unsafe_from_utf8=body2.as_span()), "ok")

        _ = tls_stop.request_stop(io.worker())
        _ = grp2^.wait_all(io)
        tls_svc.on_shard_shutdown(io)
        _ = tls_svc^
        _ = tls_dc^
        return True

    _ = run(_entry)
    print("serve_http_and_tls example OK")


def main() raises:
    var args = argv()
    if len(args) >= 2:
        var mode = String(args[1])
        if mode == "--serve-http":
            var port: UInt16 = 8080
            if len(args) >= 3:
                port = UInt16(Int(String(args[2])))
            _run_http_server(port)
            return
        if mode == "--serve-tls":
            var port: UInt16 = 8443
            if len(args) >= 3:
                port = UInt16(Int(String(args[2])))
            _run_tls_server(port)
            return

    _verify_self_contained_roundtrip()
