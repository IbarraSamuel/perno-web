"""WebSocket server extractor (`WebSocketUpgrade`) & re-exports backed by `perno_ws`.

Supports both HTTP/1.1 `101 Switching Protocols` upgrades and RFC 8441 HTTP/2
Extended CONNECT (`:protocol=websocket`, `200 OK`, requiring
`Sec-WebSocket-Version: 13` without `Sec-WebSocket-Key`), RFC 7692
`permessage-deflate`, and `WsHeartbeat`.
"""

from std.collections import List, Span
from std.memory import (
    Allocation,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from std.reflection import reflect

from perno import StopToken
from perno.bytes import Bytes
from perno.spi import Io, Send, is_structurally_send
from perno_http import (
    ArcConnectionInfo,
    Body,
    BodyChannel,
    BodyStream,
    HeaderId,
    HeaderMap,
    Method,
    Request,
    Response,
    StatusCode,
    UpgradedIo,
    Version,
)
from perno_http.spi import H2ExtendedConnectProtocol, H2StreamIo
from perno_ws import (
    NegotiatedPerMessageDeflate,
    PerMessageDeflateConfig,
    WebSocket,
    WsCloseCode,
    WsConfig,
    WsError,
    WsErrorCode,
    WsHeartbeat,
    WsHeartbeatConfig,
    WsMessage,
    WsReadHalf,
    WsWriteHalf,
)
from perno_ws.spi import (
    WS_GUID,
    WS_OPCODE_BINARY,
    WS_OPCODE_CLOSE,
    WS_OPCODE_CONTINUATION,
    WS_OPCODE_PING,
    WS_OPCODE_PONG,
    WS_OPCODE_TEXT,
    WsCodecError,
    WsFrameCodec,
    WsServerHandshake,
    WsTransport,
    base64_decode,
    base64_encode,
    compute_ws_accept,
    negotiate_server_permessage_deflate,
    sha1,
    validate_h1_ws_upgrade,
    validate_h2_ws_connect,
    validate_ws_key,
)
from perno_web._task_box import spawn_tracked_task
from perno_web.error import Rejection, WebErrorCode
from perno_web.extract import (
    FromRequest,
    RequestParts,
    ShardStreamTracker,
    WebIo,
    WebUpgradePayload,
    WebUpgradeSlot,
)


# ===-----------------------------------------------------------------------===#
# H1 Upgrade Callback Boxes (Preserving `WebUpgradePayload` Handoff)
# ===-----------------------------------------------------------------------===#


struct _WsThinUpgradeBox(Deinitable, Movable):
    var callback: def(mut WebIo, var WebSocket) thin raises -> None
    var config: WsConfig
    var protocol: Optional[String]
    var negotiated_deflate: Optional[NegotiatedPerMessageDeflate]

    def __init__(
        out self,
        callback: def(mut WebIo, var WebSocket) thin raises -> None,
        config: WsConfig,
        var protocol: Optional[String],
        negotiated_deflate: Optional[NegotiatedPerMessageDeflate],
    ):
        self.callback = callback
        self.config = config
        self.protocol = protocol^
        self.negotiated_deflate = negotiated_deflate

    def into_parts(
        deinit self,
    ) -> Tuple[
        def(
            mut WebIo, var WebSocket
        ) thin raises -> None, WsConfig, Optional[String], Optional[
            NegotiatedPerMessageDeflate
        ],
    ]:
        return (
            self.callback,
            self.config,
            self.protocol^,
            self.negotiated_deflate,
        )


def _ws_thin_run(
    raw_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut wio: WebIo,
    var upgraded: UpgradedIo,
    var req: Request,
    var resp: Response,
    stop_token: StopToken,
) raises:
    _ = req^
    _ = resp^
    var p = raw_ctx.unsafe_bitcast[_WsThinUpgradeBox]()
    var box = p.unsafe_take_pointee()
    dealloc(
        Allocation[_WsThinUpgradeBox](
            unsafe_owned_ptr=p, layout=Layout[_WsThinUpgradeBox].single()
        )
    )
    var cb, cfg, proto, neg_def = box^.into_parts()
    var ws = WebSocket.from_upgraded(
        upgraded^,
        config=cfg,
        stop_token=stop_token,
        protocol=proto^,
        is_server=True,
        negotiated_deflate=neg_def,
    )
    cb(wio, ws^)


def _ws_thin_drop(raw_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var p = raw_ctx.unsafe_bitcast[_WsThinUpgradeBox]()
    _ = p.unsafe_take_pointee()
    dealloc(
        Allocation[_WsThinUpgradeBox](
            unsafe_owned_ptr=p, layout=Layout[_WsThinUpgradeBox].single()
        )
    )


struct _WsStateUpgradeBox[S: Send & Deinitable](Deinitable, Movable):
    var state: Self.S
    var callback: def(mut WebIo, var WebSocket, var Self.S) thin raises -> None
    var config: WsConfig
    var protocol: Optional[String]
    var negotiated_deflate: Optional[NegotiatedPerMessageDeflate]

    def __init__(
        out self,
        var state: Self.S,
        callback: def(mut WebIo, var WebSocket, var Self.S) thin raises -> None,
        config: WsConfig,
        var protocol: Optional[String],
        negotiated_deflate: Optional[NegotiatedPerMessageDeflate],
    ):
        self.state = state^
        self.callback = callback
        self.config = config
        self.protocol = protocol^
        self.negotiated_deflate = negotiated_deflate

    def into_parts(
        deinit self,
    ) -> Tuple[
        Self.S,
        def(mut WebIo, var WebSocket, var Self.S) thin raises -> None,
        WsConfig,
        Optional[String],
        Optional[NegotiatedPerMessageDeflate],
    ]:
        return (
            self.state^,
            self.callback,
            self.config,
            self.protocol^,
            self.negotiated_deflate,
        )


def _ws_state_run[
    S: Send & Deinitable
](
    raw_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut wio: WebIo,
    var upgraded: UpgradedIo,
    var req: Request,
    var resp: Response,
    stop_token: StopToken,
) raises:
    _ = req^
    _ = resp^
    var p = raw_ctx.unsafe_bitcast[_WsStateUpgradeBox[S]]()
    var box = p.unsafe_take_pointee()
    dealloc(
        Allocation[_WsStateUpgradeBox[S]](
            unsafe_owned_ptr=p, layout=Layout[_WsStateUpgradeBox[S]].single()
        )
    )
    var st, cb, cfg, proto, neg_def = box^.into_parts()
    var ws = WebSocket.from_upgraded(
        upgraded^,
        config=cfg,
        stop_token=stop_token,
        protocol=proto^,
        is_server=True,
        negotiated_deflate=neg_def,
    )
    cb(wio, ws^, st^)


def _ws_state_drop[
    S: Send & Deinitable
](raw_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var p = raw_ctx.unsafe_bitcast[_WsStateUpgradeBox[S]]()
    _ = p.unsafe_take_pointee()
    dealloc(
        Allocation[_WsStateUpgradeBox[S]](
            unsafe_owned_ptr=p, layout=Layout[_WsStateUpgradeBox[S]].single()
        )
    )


struct _WsSendFnBox[F: def(mut WebIo, var WebSocket) raises -> None](
    Deinitable, Movable
):
    var callback: Self.F
    var config: WsConfig
    var protocol: Optional[String]
    var negotiated_deflate: Optional[NegotiatedPerMessageDeflate]

    def __init__(
        out self,
        var callback: Self.F,
        config: WsConfig,
        var protocol: Optional[String],
        negotiated_deflate: Optional[NegotiatedPerMessageDeflate],
    ):
        self.callback = callback^
        self.config = config
        self.protocol = protocol^
        self.negotiated_deflate = negotiated_deflate

    def into_parts(
        deinit self,
    ) -> Tuple[
        Self.F,
        WsConfig,
        Optional[String],
        Optional[NegotiatedPerMessageDeflate],
    ]:
        return (
            self.callback^,
            self.config,
            self.protocol^,
            self.negotiated_deflate,
        )


def _ws_send_fn_run[
    F: def(mut WebIo, var WebSocket) raises -> None
](
    raw_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut wio: WebIo,
    var upgraded: UpgradedIo,
    var req: Request,
    var resp: Response,
    stop_token: StopToken,
) raises:
    _ = req^
    _ = resp^
    var p = raw_ctx.unsafe_bitcast[_WsSendFnBox[F]]()
    var box = p.unsafe_take_pointee()
    dealloc(
        Allocation[_WsSendFnBox[F]](
            unsafe_owned_ptr=p, layout=Layout[_WsSendFnBox[F]].single()
        )
    )
    var cb, cfg, proto, neg_def = box^.into_parts()
    var ws = WebSocket.from_upgraded(
        upgraded^,
        config=cfg,
        stop_token=stop_token,
        protocol=proto^,
        is_server=True,
        negotiated_deflate=neg_def,
    )
    cb(wio, ws^)


def _ws_send_fn_drop[
    F: def(mut WebIo, var WebSocket) raises -> None
](raw_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var p = raw_ctx.unsafe_bitcast[_WsSendFnBox[F]]()
    _ = p.unsafe_take_pointee()
    dealloc(
        Allocation[_WsSendFnBox[F]](
            unsafe_owned_ptr=p, layout=Layout[_WsSendFnBox[F]].single()
        )
    )


# ===-----------------------------------------------------------------------===#
# RFC 8441 HTTP/2 Extended CONNECT Fiber Boxes (Tracked via ShardStreamTracker)
# ===-----------------------------------------------------------------------===#


struct _H2WsThinPayload(Deinitable, Movable):
    var ws: WebSocket
    var callback: def(mut WebIo, var WebSocket) thin raises -> None

    def __init__(
        out self,
        var ws: WebSocket,
        callback: def(mut WebIo, var WebSocket) thin raises -> None,
    ):
        self.ws = ws^
        self.callback = callback

    def run(deinit self, mut wio: WebIo):
        try:
            self.callback(wio, self.ws^)
        except:
            pass


def _h2_ws_thin_entry(mut wio: WebIo, var payload: _H2WsThinPayload):
    payload^.run(wio)


struct _H2WsStatePayload[S: Send & Deinitable](Deinitable, Movable):
    var ws: WebSocket
    var state: Self.S
    var callback: def(mut WebIo, var WebSocket, var Self.S) thin raises -> None

    def __init__(
        out self,
        var ws: WebSocket,
        var state: Self.S,
        callback: def(mut WebIo, var WebSocket, var Self.S) thin raises -> None,
    ):
        self.ws = ws^
        self.state = state^
        self.callback = callback

    def run(deinit self, mut wio: WebIo):
        try:
            self.callback(wio, self.ws^, self.state^)
        except:
            pass


def _h2_ws_state_entry[
    S: Send & Deinitable
](mut wio: WebIo, var payload: _H2WsStatePayload[S]):
    payload^.run(wio)


struct _H2WsSendFnPayload[F: def(mut WebIo, var WebSocket) raises -> None](
    Deinitable, Movable
):
    var ws: WebSocket
    var callback: Self.F

    def __init__(out self, var ws: WebSocket, var callback: Self.F):
        self.ws = ws^
        self.callback = callback^

    def run(deinit self, mut wio: WebIo):
        try:
            self.callback(wio, self.ws^)
        except:
            pass


def _h2_ws_send_fn_entry[
    F: def(mut WebIo, var WebSocket) raises -> None
](mut wio: WebIo, var payload: _H2WsSendFnPayload[F]):
    payload^.run(wio)


# ===-----------------------------------------------------------------------===#
# WebSocketUpgrade (`FromRequest` for H1.1 `101` & RFC 8441 H2 `200 OK`)
# ===-----------------------------------------------------------------------===#


struct WebSocketUpgrade(Deinitable, FromRequest, Movable):
    """`FromRequest` extractor validating RFC 6455 HTTP/1.1 upgrades and RFC 8441 HTTP/2 Extended CONNECT.
    """

    var config: WsConfig
    var is_h2: Bool
    var key: String
    var accept: String
    var requested_protocols: List[String]
    var selected_protocol: Optional[String]
    var _ext_headers: HeaderMap
    var _upgrade_slot: Optional[WebUpgradeSlot]
    var _h2_io: Optional[WebIo]
    var _h2_body_stream: Optional[BodyStream]
    var _h2_conn_info: Optional[ArcConnectionInfo]
    var _h2_tracker: Optional[ShardStreamTracker]

    def __init__(
        out self,
        var key: String,
        var accept: String,
        var requested_protocols: List[String] = List[String](),
        config: WsConfig = WsConfig(),
        var upgrade_slot: Optional[WebUpgradeSlot] = None,
        is_h2: Bool = False,
        var ext_headers: HeaderMap = HeaderMap(),
        var h2_io: Optional[WebIo] = None,
        var h2_body_stream: Optional[BodyStream] = None,
        var h2_conn_info: Optional[ArcConnectionInfo] = None,
        var h2_tracker: Optional[ShardStreamTracker] = None,
    ):
        self.config = config
        self.is_h2 = is_h2
        self.key = key^
        self.accept = accept^
        self.requested_protocols = requested_protocols^
        self.selected_protocol = None
        self._ext_headers = ext_headers^
        self._upgrade_slot = upgrade_slot^
        self._h2_io = h2_io^
        self._h2_body_stream = h2_body_stream^
        self._h2_conn_info = h2_conn_info^
        self._h2_tracker = h2_tracker^

    def __init__(out self, *, deinit move: Self):
        self.config = move.config
        self.is_h2 = move.is_h2
        self.key = move.key^
        self.accept = move.accept^
        self.requested_protocols = move.requested_protocols^
        self.selected_protocol = move.selected_protocol^
        self._ext_headers = move._ext_headers^
        self._upgrade_slot = move._upgrade_slot^
        self._h2_io = move._h2_io^
        self._h2_body_stream = move._h2_body_stream^
        self._h2_conn_info = move._h2_conn_info^
        self._h2_tracker = move._h2_tracker^

    def __deinit__(deinit self):
        if self._h2_body_stream:
            var bs = self._h2_body_stream.unsafe_take()
            bs.abort()

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        # Copy Sec-WebSocket-Extensions values so permessage-deflate can be
        # negotiated dynamically after `.with_config(...)` / `.permessage_deflate(...)`.
        var ext_hdrs = HeaderMap()
        var ext_vals = List[Bytes]()
        parts.headers.get_all_into(HeaderId.SEC_WEBSOCKET_EXTENSIONS, ext_vals)
        for i in range(len(ext_vals)):
            ext_hdrs.append_validated(
                HeaderId.SEC_WEBSOCKET_EXTENSIONS, Bytes(), ext_vals[i].copy()
            )

        if parts.version == Version.HTTP_2_0:
            # Non-extended HTTP/2 requests (e.g. GET /ws) receive 426 Upgrade Required.
            if (
                parts.method != Method.CONNECT
                or not parts.extensions.contains[H2ExtendedConnectProtocol]()
            ):
                body^.abort()
                raise Rejection.simple(
                    StatusCode.UPGRADE_REQUIRED,
                    WebErrorCode.UPGRADE_REQUIRED,
                    "websocket over HTTP/2 requires RFC 8441 Extended CONNECT",
                )
            var hs: WsServerHandshake
            try:
                hs = validate_h2_ws_connect(
                    parts.method,
                    parts.version,
                    parts.headers,
                    parts.extensions,
                    PerMessageDeflateConfig(),
                )
            except err:
                body^.abort()
                raise Rejection.bad_request(
                    err.message, WebErrorCode.WS_HANDSHAKE_FAILED
                )

            var b_mut = body^
            var bstream: BodyStream
            if b_mut.is_stream():
                var opt_s = b_mut.take_stream()
                bstream = opt_s.unsafe_take()
            elif b_mut.is_empty():
                _ = b_mut^
                bstream = BodyStream.from_chunks(List[Bytes]())
            else:
                var chunks = List[Bytes]()
                var opt_b = b_mut.as_bytes()
                chunks.append(opt_b.unsafe_take())
                _ = b_mut^
                bstream = BodyStream.from_chunks(chunks^)

            var conn_info = parts.connection_info.copy()
            if not conn_info:
                if case .some(ci_ptr) = parts.extensions.get[
                    ArcConnectionInfo
                ]():
                    conn_info = Optional(ci_ptr[].copy())

            var tracker: Optional[ShardStreamTracker] = None
            if case .some(tp) = parts._stream_tracker:
                tracker = Optional(tp[].copy())

            return Self(
                key=hs.key,
                accept=hs.accept,
                requested_protocols=hs.requested_protocols.copy(),
                is_h2=True,
                ext_headers=ext_hdrs^,
                h2_io=Optional(WebIo.from_io(io)),
                h2_body_stream=Optional(bstream^),
                h2_conn_info=conn_info^,
                h2_tracker=tracker^,
            )

        if parts.version != Version.HTTP_1_1:
            body^.abort()
            raise Rejection.simple(
                StatusCode.UPGRADE_REQUIRED,
                WebErrorCode.UPGRADE_REQUIRED,
                (
                    "websocket upgrade requires HTTP/1.1 or HTTP/2 Extended"
                    " CONNECT"
                ),
            )

        body^.abort()
        var hs: WsServerHandshake
        try:
            hs = validate_h1_ws_upgrade(
                parts.method,
                parts.version,
                parts.headers,
                PerMessageDeflateConfig(),
            )
        except err:
            raise Rejection.bad_request(
                err.message, WebErrorCode.WS_HANDSHAKE_FAILED
            )

        var slot = WebUpgradeSlot()
        _ = parts.extensions.insert(slot.copy())
        return Self(
            key=hs.key,
            accept=hs.accept,
            requested_protocols=hs.requested_protocols.copy(),
            upgrade_slot=Optional(slot^),
            is_h2=False,
            ext_headers=ext_hdrs^,
        )

    def with_config(deinit self, config: WsConfig) -> Self:
        var out = self^
        out.config = config
        return out^

    def max_frame_bytes(deinit self, max_bytes: Int) -> Self:
        var out = self^
        out.config.max_frame_bytes = max_bytes
        return out^

    def max_message_bytes(deinit self, max_bytes: Int) -> Self:
        var out = self^
        out.config.max_message_bytes = max_bytes
        return out^

    def auto_pong(deinit self, enabled: Bool) -> Self:
        var out = self^
        out.config.auto_pong = enabled
        return out^

    def permessage_deflate(
        deinit self, config: PerMessageDeflateConfig
    ) -> Self:
        """Configures RFC 7692 `permessage-deflate` negotiation."""
        var out = self^
        out.config.permessage_deflate = config
        return out^

    def protocols(
        mut self, allowlist: Span[StaticString, _]
    ) -> Optional[String]:
        """Negotiates the first matching subprotocol from `allowlist`."""
        for i in range(len(self.requested_protocols)):
            var req_b = self.requested_protocols[i].as_bytes()
            for j in range(len(allowlist)):
                if req_b == allowlist[j].as_bytes():
                    var sel = String(allowlist[j])
                    self.selected_protocol = Optional(sel)
                    return Optional(sel)
        return None

    def _negotiate_deflate(self) -> Optional[NegotiatedPerMessageDeflate]:
        return negotiate_server_permessage_deflate(
            self._ext_headers, self.config.permessage_deflate
        )

    def _build_handshake_headers(
        self, neg_def: Optional[NegotiatedPerMessageDeflate]
    ) -> HeaderMap:
        var hs = WsServerHandshake(
            is_h2=self.is_h2,
            key=self.key,
            accept=self.accept,
            requested_protocols=self.requested_protocols.copy(),
            negotiated_deflate=neg_def,
        )
        hs.selected_protocol = self.selected_protocol.copy()
        return hs.build_response_headers()

    def _build_101_response(
        self,
        var payload: WebUpgradePayload,
        neg_def: Optional[NegotiatedPerMessageDeflate],
    ) -> Response:
        var hdrs = self._build_handshake_headers(neg_def)
        if case .some(ref slot) = self._upgrade_slot:
            slot.set(payload^)
        return Response(
            status=StatusCode.SWITCHING_PROTOCOLS,
            headers=hdrs^,
            body=Body.empty(),
        )

    def _prepare_h2_ws(
        mut self, neg_def: Optional[NegotiatedPerMessageDeflate]
    ) -> Tuple[WebIo, WebSocket, Body, Optional[ShardStreamTracker]]:
        var wio = self._h2_io.unsafe_take()
        var in_stream = self._h2_body_stream.unsafe_take()
        var conn_info = self._h2_conn_info^
        self._h2_conn_info = None
        var tracker = self._h2_tracker^
        self._h2_tracker = None

        var ws_stop = StopToken()
        if case .some(ref tr) = tracker:
            ws_stop = Pointer(to=tr).unsafe_mut_cast[True]()[].stop_token()

        var tx, out_body = BodyChannel.open(wio, capacity=16)
        var h2_io = H2StreamIo.from_server_parts(in_stream^, tx^, conn_info^)
        var ws = WebSocket.from_h2_stream(
            h2_io^,
            config=self.config,
            stop_token=ws_stop,
            protocol=self.selected_protocol.copy(),
            is_server=True,
            negotiated_deflate=neg_def,
        )
        return (wio^, ws^, out_body^, tracker^)

    def on_upgrade(
        deinit self,
        callback: def(mut WebIo, var WebSocket) thin raises -> None,
    ) -> Response:
        """Upgrades the H1.1 (`101`) or RFC 8441 H2 (`200`) connection using a zero-capture `thin` handler.
        """
        var s = self^
        var neg_def = s._negotiate_deflate()
        if not s.is_h2:
            var a = alloc(Layout[_WsThinUpgradeBox].single())
            var ptr = a^.unsafe_leak()
            ptr.unsafe_write(
                _WsThinUpgradeBox(
                    callback, s.config, s.selected_protocol.copy(), neg_def
                )
            )
            var payload = WebUpgradePayload(
                ptr.unsafe_bitcast[NoneType](),
                _ws_thin_run,
                Optional[
                    def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None
                ](_ws_thin_drop),
            )
            return s._build_101_response(payload^, neg_def)

        var hdrs = s._build_handshake_headers(neg_def)
        var wio, ws, out_body, tracker = s._prepare_h2_ws(neg_def)
        if not wio.supports_concurrency():
            try:
                callback(wio, ws^)
            except:
                pass
            return Response(status=StatusCode.OK, headers=hdrs^, body=out_body^)

        try:
            spawn_tracked_task[_H2WsThinPayload, _h2_ws_thin_entry](
                wio,
                _H2WsThinPayload(ws^, callback),
                tracker^,
            )
        except:
            out_body^.abort()
            return Rejection.internal(
                "failed to spawn h2 websocket"
            ).into_response()
        return Response(status=StatusCode.OK, headers=hdrs^, body=out_body^)

    def on_upgrade[
        S: Send & Deinitable,
    ](
        deinit self,
        var state: S,
        callback: def(mut WebIo, var WebSocket, var S) thin raises -> None,
    ) -> Response:
        """Upgrades the H1.1 (`101`) or RFC 8441 H2 (`200`) connection with explicitly `Send` state `S`.
        """
        var s = self^
        var neg_def = s._negotiate_deflate()
        if not s.is_h2:
            var a = alloc(Layout[_WsStateUpgradeBox[S]].single())
            var ptr = a^.unsafe_leak()
            ptr.unsafe_write(
                _WsStateUpgradeBox[S](
                    state^,
                    callback,
                    s.config,
                    s.selected_protocol.copy(),
                    neg_def,
                )
            )
            var payload = WebUpgradePayload(
                ptr.unsafe_bitcast[NoneType](),
                _ws_state_run[S],
                Optional[
                    def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None
                ](_ws_state_drop[S]),
            )
            return s._build_101_response(payload^, neg_def)

        var hdrs = s._build_handshake_headers(neg_def)
        var wio, ws, out_body, tracker = s._prepare_h2_ws(neg_def)
        if not wio.supports_concurrency():
            try:
                callback(wio, ws^, state^)
            except:
                pass
            return Response(status=StatusCode.OK, headers=hdrs^, body=out_body^)

        try:
            spawn_tracked_task[_H2WsStatePayload[S], _h2_ws_state_entry[S]](
                wio,
                _H2WsStatePayload[S](ws^, state^, callback),
                tracker^,
            )
        except:
            out_body^.abort()
            return Rejection.internal(
                "failed to spawn h2 websocket"
            ).into_response()
        return Response(status=StatusCode.OK, headers=hdrs^, body=out_body^)

    def on_upgrade_send[
        F: def(mut WebIo, var WebSocket) raises -> None,
    ](deinit self, var callback: F) -> Response where (
        is_structurally_send[F]()
    ) else ("WebSocket on_upgrade callback captures must be Send-safe"):
        """Upgrades the H1.1 (`101`) or RFC 8441 H2 (`200`) connection with a structurally `Send`-verified closure.
        """
        var s = self^
        var neg_def = s._negotiate_deflate()
        if not s.is_h2:
            var a = alloc(Layout[_WsSendFnBox[F]].single())
            var ptr = a^.unsafe_leak()
            ptr.unsafe_write(
                _WsSendFnBox[F](
                    callback^, s.config, s.selected_protocol.copy(), neg_def
                )
            )
            var payload = WebUpgradePayload(
                ptr.unsafe_bitcast[NoneType](),
                _ws_send_fn_run[F],
                Optional[
                    def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None
                ](_ws_send_fn_drop[F]),
            )
            return s._build_101_response(payload^, neg_def)

        var hdrs = s._build_handshake_headers(neg_def)
        var wio, ws, out_body, tracker = s._prepare_h2_ws(neg_def)
        if not wio.supports_concurrency():
            try:
                callback(wio, ws^)
            except:
                pass
            return Response(status=StatusCode.OK, headers=hdrs^, body=out_body^)

        try:
            spawn_tracked_task[_H2WsSendFnPayload[F], _h2_ws_send_fn_entry[F]](
                wio,
                _H2WsSendFnPayload[F](ws^, callback^),
                tracker^,
            )
        except:
            out_body^.abort()
            return Rejection.internal(
                "failed to spawn h2 websocket"
            ).into_response()
        return Response(status=StatusCode.OK, headers=hdrs^, body=out_body^)
