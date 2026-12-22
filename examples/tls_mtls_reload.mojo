"""Example 5: Live TLS Hot-Reload (`TlsReloadHandle`), Ticket Key Rotation, & Typed mTLS `ConnInfo` Accessors."""

from std.collections import List
from std.memory import MutPointer, Pointer
from std.testing import assert_equal, assert_true

from perno import (
    FiberIo,
    IoGroup,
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
    Response,
    ServerConfig,
    StatusCode,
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
from perno_web import App, ConnInfo
from perno_web.spi import TlsReloadHandle, serve_tls_listener, text_response

# Loopback demo only — self-signed EC P-256 test certificates (valid 2020-2040).
# Do NOT use these demo certificates or private keys in production!
comptime _CA_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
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

comptime _INTERMEDIATE_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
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

comptime _SERVER_LEAF_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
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

comptime _SERVER_KEY_PEM: StaticString = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIFNYPXwcBruEiiuQlrRmlaRsJz9/mJY3klTVWrBmb+W4oAoGCCqGSM49
AwEHoUQDQgAEkxAguyVH8qaLmujjSqWxIhNj6HU0HZy/UyNyKQvCJjlchodyXigs
KX7nXwbbIQM19UCXhs6mOQXfCu3oW6uZeg==
-----END EC PRIVATE KEY-----
"""

comptime _ALT_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIBtjCCAVugAwIBAgICC7swCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g
VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowGTEX
MBUGA1UEAwwOYXBpLnBlcm5vLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AAQ2nENwjFbalrpBWhFanc1CGfAPAAU4ylyJ33yh3XRAnTDXQEFW871XTQDw4D/p
pfsxGs/1WutXiyaZ9Wh+/Q7Co4GOMIGLMB0GA1UdDgQWBBTB7ZxOVhVMcd4WVY+z
eQ5Rbc9zJTAfBgNVHSMEGDAWgBSylk4pSNswnofuLygvHMfe5TjAnzAJBgNVHRME
AjAAMA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAZBgNVHREE
EjAQgg5hcGkucGVybm8udGVzdDAKBggqhkjOPQQDAgNJADBGAiEApev1t9M5q58q
EqG53zPaAfSSc5Fgd8x93pcoTt+HhnACIQDbHWxzq1k4EW1EdzNccOWeZoArDukp
h0UxGws/rNfw7w==
-----END CERTIFICATE-----
"""

comptime _ALT_KEY_PEM: StaticString = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIDmAspfXGq5iwaZEXkguLfZgB7tMhbahXXr5DI1zV6mxoAoGCCqGSM49
AwEHoUQDQgAENpxDcIxW2pa6QVoRWp3NQhnwDwAFOMpcid98od10QJ0w10BBVvO9
V00A8OA/6aX7MRrP9VrrV4smmfVofv0Owg==
-----END EC PRIVATE KEY-----
"""

comptime _CLIENT_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIBlTCCATygAwIBAgICD6EwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g
VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowFzEV
MBMGA1UEAwwMcGVybm8tY2xpZW50MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
3ehA70ZbECpA64wkOiczNbL8TjwV4Jio4yZIKff3tf2Foc1EdOZzIUVqW/BuHquf
s51BQrmv0bM4sjshr5KTyqNyMHAwHQYDVR0OBBYEFGu9z9zmY5T/ScIt84a32c1T
hKtIMB8GA1UdIwQYMBaAFLKWTilI2zCeh+4vKC8cx97lOMCfMAkGA1UdEwQCMAAw
DgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMCMAoGCCqGSM49BAMC
A0cAMEQCIFp2bOHNOHuDeErCYDQPoHH99Z05q+W5blUGTD10DoekAiB+h+wTA8L5
pPOkCnPFto/d2Ieort6qKUB9yv9x29oZnA==
-----END CERTIFICATE-----
"""

comptime _CLIENT_KEY_PEM: StaticString = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIPtSjceh0t/IKnRSN53+eYek3LgpQInssvTWhGW02QMEoAoGCCqGSM49
AwEHoUQDQgAE3ehA70ZbECpA64wkOiczNbL8TjwV4Jio4yZIKff3tf2Foc1EdOZz
IUVqW/BuHqufs51BQrmv0bM4sjshr5KTyg==
-----END EC PRIVATE KEY-----
"""


def _mtls_whoami(var ci: ConnInfo) raises -> Response:
    assert_true(ci.is_tls())
    assert_equal(ci.tls_version().value(), TlsVersion.TLS_1_3)
    assert_equal(ci.alpn().value(), String("http/1.1"))
    assert_true(Bool(ci.cipher_name()))
    assert_true(ci.peer_verified())
    var subj = ci.peer_subject().value()
    var iss = ci.peer_issuer().value()
    assert_true(subj.byte_length() > 0)
    assert_true(iss.byte_length() > 0)
    assert_true(Bool(ci.peer_cert_der()))
    assert_true(len(ci.peer_cert_chain_der()) >= 1)
    var sni = ci.sni().or_else("none")
    return text_response(String("ok|", sni, "|", subj))


def _make_mtls_server_cfg(
    cert_pem: String, key_pem: StaticString
) raises -> TlsServerConfig:
    var client_ca = RootCertStore.empty()
    _ = client_ca.add_pem_bytes(_CA_CERT_PEM.as_bytes())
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
    _ = roots.add_pem_bytes(_CA_CERT_PEM.as_bytes())
    var ccert = CertKeyPair.from_pem_bytes(
        _CLIENT_CERT_PEM.as_bytes(), _CLIENT_KEY_PEM.as_bytes()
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


def main() raises:
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var app = App()
        app.get("/whoami", _mtls_whoami)
        var svc = app^.into_service()
        var dc = DateCache()

        var chain_pem = String(_SERVER_LEAF_CERT_PEM) + String(
            _INTERMEDIATE_CERT_PEM
        )
        var acceptor = TlsAcceptor(
            _make_mtls_server_cfg(chain_pem, _SERVER_KEY_PEM)
        )
        var reload_handle = TlsReloadHandle.from_acceptor(acceptor)

        var tcp_l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = tcp_l.local_addr()
        var tls_l = TlsListener(tcp_l^, acceptor.copy())

        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _TlsSrvArg(
                tls_l^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                stop_src.token(),
            ),
            _serve_tls_task[type_of(svc)],
            usable_stack_bytes=256 * 1024,
        )

        var connector = _make_mtls_client_connector()

        # 1. Connect before reload using SNI="localhost"
        var tcp1 = TcpStream.connect(io, addr)
        var tls1 = connector.connect(io, tcp1^, String("localhost"))
        var c1 = ClientConnection.handshake_h1(io, MaybeTlsStream.tls(tls1^))
        var body1: String
        with c1^.closing(io) as conn1:
            var req1 = (
                Request.builder()
                .uri("/whoami")
                .header(HeaderId.HOST, "localhost")
                .build()
            )
            var r1 = conn1.send(io, req1^)
            assert_equal(r1.status, StatusCode.OK)
            body1 = String(
                unsafe_from_utf8=r1.take_body().collect(io).as_span()
            )
        assert_true(body1.startswith("ok|localhost|"))

        # 2. Live TLS hot-reload + session ticket key rotation without restarting server!
        reload_handle.rotate_ticket_keys_random()
        reload_handle.reload(
            _make_mtls_server_cfg(String(_ALT_CERT_PEM), _ALT_KEY_PEM)
        )

        # 3. Connect after reload using SNI="api.perno.test"
        var tcp2 = TcpStream.connect(io, addr)
        var tls2 = connector.connect(io, tcp2^, String("api.perno.test"))
        var c2 = ClientConnection.handshake_h1(io, MaybeTlsStream.tls(tls2^))
        var body2: String
        with c2^.closing(io) as conn2:
            var req2 = (
                Request.builder()
                .uri("/whoami")
                .header(HeaderId.HOST, "api.perno.test")
                .build()
            )
            var r2 = conn2.send(io, req2^)
            assert_equal(r2.status, StatusCode.OK)
            body2 = String(
                unsafe_from_utf8=r2.take_body().collect(io).as_span()
            )
        assert_true(body2.startswith("ok|api.perno.test|"))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        svc.on_shard_shutdown(io)
        _ = svc^
        _ = dc^
        print("tls_mtls_reload example OK")
        return True

    _ = run(_entry)
