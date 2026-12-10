"""Pure-Mojo RFC 6455 WebSockets over `perno_http.UpgradedIo` (`WsFrameCodec`, `WebSocketUpgrade`, `WebSocket`, split halves)."""

from std.collections import Array, List, Span
from std.memory import (
    Allocation,
    Layout,
    MutOpaquePointer,
    MutPointer,
    alloc,
    dealloc,
    forget_deinit,
)

from perno import Duration, IoError, StopToken
from perno.bytes import Bytes, BytesMut, validate_utf8
from perno.spi import Io, Send, is_structurally_send
from perno_http import (
    Body,
    HeaderId,
    HeaderMap,
    Method,
    Request,
    Response,
    StatusCode,
    UpgradedIo,
    UpgradedReadHalf,
    UpgradedWriteHalf,
    Version,
)
from perno_http.spi import ascii_eq_ignore_case, trim_ows
from perno_web.error import Rejection, WebError, WebErrorCode
from perno_web.extract import (
    FromRequest,
    RequestParts,
    WebIo,
    WebUpgradePayload,
    WebUpgradeSlot,
)


comptime WS_GUID: StaticString = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

comptime WS_OPCODE_CONTINUATION: UInt8 = 0x0
comptime WS_OPCODE_TEXT: UInt8 = 0x1
comptime WS_OPCODE_BINARY: UInt8 = 0x2
comptime WS_OPCODE_CLOSE: UInt8 = 0x8
comptime WS_OPCODE_PING: UInt8 = 0x9
comptime WS_OPCODE_PONG: UInt8 = 0xA


# ===-----------------------------------------------------------------------===#
# Pure-Mojo FIPS 180-4 SHA-1 & RFC 4648 Base64
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _rotl32(x: UInt32, n: UInt32) -> UInt32:
    return (x << n) | (x >> (UInt32(32) - n))


def sha1(data: Span[UInt8, _]) -> Array[UInt8, 20]:
    """Computes raw 20-byte FIPS 180-4 SHA-1 digest in pure Mojo."""
    var msg_len = len(data)
    var bit_len = UInt64(msg_len) * UInt64(8)

    # Padded length: multiple of 64 bytes with 0x80 + zeros + 8-byte big-endian bit_len
    var rem = (msg_len + 9) % 64
    var pad_total = msg_len + 9 + ((64 - rem) if rem != 0 else 0)
    var padded = List[UInt8](capacity=pad_total)
    for i in range(msg_len):
        padded.append(data[i])
    padded.append(0x80)
    while len(padded) + 8 < pad_total:
        padded.append(0x00)
    for shift in range(8):
        var b = UInt8((bit_len >> UInt64((7 - shift) * 8)) & 0xFF)
        padded.append(b)

    var h0: UInt32 = 0x67452301
    var h1: UInt32 = 0xEFCDAB89
    var h2: UInt32 = 0x98BADCFE
    var h3: UInt32 = 0x10325476
    var h4: UInt32 = 0xC3D2E1F0

    var w = Array[UInt32, 80](fill=UInt32(0))
    var nblocks = len(padded) // 64
    for blk in range(nblocks):
        var off = blk * 64
        for t in range(16):
            var p = off + t * 4
            w[t] = (
                (UInt32(padded[p]) << 24)
                | (UInt32(padded[p + 1]) << 16)
                | (UInt32(padded[p + 2]) << 8)
                | UInt32(padded[p + 3])
            )
        for t in range(16, 80):
            w[t] = _rotl32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1)

        var a = h0
        var b = h1
        var c = h2
        var d = h3
        var e = h4

        for t in range(80):
            var f: UInt32
            var k: UInt32
            if t < 20:
                f = (b & c) | ((~b) & d)
                k = 0x5A827999
            elif t < 40:
                f = b ^ c ^ d
                k = 0x6ED9EBA1
            elif t < 60:
                f = (b & c) | (b & d) | (c & d)
                k = 0x8F1BBCDC
            else:
                f = b ^ c ^ d
                k = 0xCA62C1D6

            var temp = _rotl32(a, 5) + f + e + k + w[t]
            e = d
            d = c
            c = _rotl32(b, 30)
            b = a
            a = temp

        h0 += a
        h1 += b
        h2 += c
        h3 += d
        h4 += e

    var out = Array[UInt8, 20](fill=UInt8(0))
    var hs: Array[UInt32, 5] = [h0, h1, h2, h3, h4]
    for idx in range(5):
        var val = hs[idx]
        out[idx * 4 + 0] = UInt8((val >> 24) & 0xFF)
        out[idx * 4 + 1] = UInt8((val >> 16) & 0xFF)
        out[idx * 4 + 2] = UInt8((val >> 8) & 0xFF)
        out[idx * 4 + 3] = UInt8(val & 0xFF)
    return out^


comptime _B64_ALPHABET: StaticString = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)


def base64_encode(data: Span[UInt8, _]) -> String:
    """Encodes bytes into standard RFC 4648 Base64 with `=` padding."""
    var n = len(data)
    if n == 0:
        return String()
    var alpha = _B64_ALPHABET.as_bytes()
    var out_cap = ((n + 2) // 3) * 4
    var out = List[UInt8](capacity=out_cap)
    var i = 0
    while i + 3 <= n:
        var b0 = UInt32(data[i])
        var b1 = UInt32(data[i + 1])
        var b2 = UInt32(data[i + 2])
        var triple = (b0 << 16) | (b1 << 8) | b2
        out.append(alpha[Int((triple >> 18) & 0x3F)])
        out.append(alpha[Int((triple >> 12) & 0x3F)])
        out.append(alpha[Int((triple >> 6) & 0x3F)])
        out.append(alpha[Int(triple & 0x3F)])
        i += 3
    var rem = n - i
    if rem == 1:
        var b0 = UInt32(data[i])
        var triple = b0 << 16
        out.append(alpha[Int((triple >> 18) & 0x3F)])
        out.append(alpha[Int((triple >> 12) & 0x3F)])
        out.append(UInt8(ord("=")))
        out.append(UInt8(ord("=")))
    elif rem == 2:
        var b0 = UInt32(data[i])
        var b1 = UInt32(data[i + 1])
        var triple = (b0 << 16) | (b1 << 8)
        out.append(alpha[Int((triple >> 18) & 0x3F)])
        out.append(alpha[Int((triple >> 12) & 0x3F)])
        out.append(alpha[Int((triple >> 6) & 0x3F)])
        out.append(UInt8(ord("=")))
    return String(unsafe_from_utf8=Span(out))


@inline(.always)
def _b64_val(b: UInt8) -> Int:
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return Int(b - UInt8(ord("A")))
    if b >= UInt8(ord("a")) and b <= UInt8(ord("z")):
        return Int(b - UInt8(ord("a"))) + 26
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return Int(b - UInt8(ord("0"))) + 52
    if b == UInt8(ord("+")):
        return 62
    if b == UInt8(ord("/")):
        return 63
    return -1


def base64_decode(data: Span[UInt8, _]) raises WebError -> List[UInt8]:
    """Strictly decodes RFC 4648 Base64, rejecting invalid characters or padding.
    """
    var n = len(data)
    if n == 0:
        return List[UInt8]()
    if (n % 4) != 0:
        raise WebError.simple(
            WebErrorCode.WS_HANDSHAKE_FAILED, "invalid base64 length"
        )
    var pad = 0
    if data[n - 1] == UInt8(ord("=")):
        pad += 1
        if data[n - 2] == UInt8(ord("=")):
            pad += 1

    var out = List[UInt8](capacity=(n // 4) * 3 - pad)
    var i = 0
    while i < n:
        var is_last = (i + 4) == n
        var c0 = _b64_val(data[i])
        var c1 = _b64_val(data[i + 1])
        if c0 < 0 or c1 < 0:
            raise WebError.simple(
                WebErrorCode.WS_HANDSHAKE_FAILED, "invalid base64 character"
            )
        var b2 = data[i + 2]
        var b3 = data[i + 3]
        if is_last and pad == 2:
            if b2 != UInt8(ord("=")) or b3 != UInt8(ord("=")):
                raise WebError.simple(
                    WebErrorCode.WS_HANDSHAKE_FAILED, "invalid base64 padding"
                )
            if (c1 & 0x0F) != 0:
                raise WebError.simple(
                    WebErrorCode.WS_HANDSHAKE_FAILED,
                    "non-canonical base64 padding bits",
                )
            out.append(UInt8((c0 << 2) | (c1 >> 4)))
        elif is_last and pad == 1:
            var c2 = _b64_val(b2)
            if c2 < 0 or b3 != UInt8(ord("=")):
                raise WebError.simple(
                    WebErrorCode.WS_HANDSHAKE_FAILED, "invalid base64 padding"
                )
            if (c2 & 0x03) != 0:
                raise WebError.simple(
                    WebErrorCode.WS_HANDSHAKE_FAILED,
                    "non-canonical base64 padding bits",
                )
            out.append(UInt8((c0 << 2) | (c1 >> 4)))
            out.append(UInt8(((c1 & 0x0F) << 4) | (c2 >> 2)))
        else:
            var c2 = _b64_val(b2)
            var c3 = _b64_val(b3)
            if c2 < 0 or c3 < 0:
                raise WebError.simple(
                    WebErrorCode.WS_HANDSHAKE_FAILED,
                    "invalid base64 character",
                )
            out.append(UInt8((c0 << 2) | (c1 >> 4)))
            out.append(UInt8(((c1 & 0x0F) << 4) | (c2 >> 2)))
            out.append(UInt8(((c2 & 0x03) << 6) | c3))
        i += 4
    return out^


def compute_ws_accept(key: Span[UInt8, _]) -> String:
    """Computes `Base64(SHA1(Sec-WebSocket-Key + WS_GUID))` per RFC 6455."""
    var guid_b = WS_GUID.as_bytes()
    var combined = List[UInt8](capacity=len(key) + len(guid_b))
    for i in range(len(key)):
        combined.append(key[i])
    for i in range(len(guid_b)):
        combined.append(guid_b[i])
    var digest = sha1(Span(combined))
    return base64_encode(Span(digest))


# ===-----------------------------------------------------------------------===#
# WsConfig, WsCloseCode, WsMessage
# ===-----------------------------------------------------------------------===#


struct WsConfig(Copyable, Defaultable, Movable, Send, TrivialRegisterPassable):
    """WebSocket framing and close-handshake security limits."""

    var max_frame_bytes: Int
    var max_message_bytes: Int
    var auto_pong: Bool
    var close_timeout: Duration

    @inline(.always)
    def __init__(
        out self,
        max_frame_bytes: Int = 1 * 1024 * 1024,
        max_message_bytes: Int = 16 * 1024 * 1024,
        auto_pong: Bool = True,
        close_timeout: Duration = Duration.secs(5),
    ):
        self.max_frame_bytes = max_frame_bytes
        self.max_message_bytes = max_message_bytes
        self.auto_pong = auto_pong
        self.close_timeout = close_timeout


struct WsCloseCode(
    Copyable, Defaultable, Equatable, Send, TrivialRegisterPassable, Writable
):
    """RFC 6455 WebSocket close status codes and wire validation."""

    var code: UInt16

    comptime NORMAL: UInt16 = 1000
    comptime GOING_AWAY: UInt16 = 1001
    comptime PROTOCOL_ERROR: UInt16 = 1002
    comptime UNSUPPORTED_DATA: UInt16 = 1003
    comptime NO_STATUS_RECEIVED: UInt16 = 1005
    comptime ABNORMAL_CLOSURE: UInt16 = 1006
    comptime INVALID_PAYLOAD: UInt16 = 1007
    comptime POLICY_VIOLATION: UInt16 = 1008
    comptime MESSAGE_TOO_BIG: UInt16 = 1009
    comptime MANDATORY_EXTENSION: UInt16 = 1010
    comptime INTERNAL_ERROR: UInt16 = 1011
    comptime SERVICE_RESTART: UInt16 = 1012
    comptime TRY_AGAIN_LATER: UInt16 = 1013
    comptime BAD_GATEWAY: UInt16 = 1014
    comptime TLS_HANDSHAKE: UInt16 = 1015

    @inline(.always)
    def __init__(out self):
        self.code = Self.NORMAL

    @inline(.always)
    def __init__(out self, code: UInt16):
        self.code = code

    @staticmethod
    @inline(.always)
    def is_valid_wire_code(code: UInt16) -> Bool:
        """Returns True iff `code` is valid in an RFC 6455 Close frame payload.
        """
        if code < 1000 or code >= 5000:
            return False
        if code == 1004 or code == 1005 or code == 1006 or code == 1015:
            return False
        return True

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.code)


struct WsMessage(Copyable, Defaultable, Deinitable, Equatable, Movable, Send):
    """RFC 6455 WebSocket message (`TEXT`, `BINARY`, `PING`, `PONG`, `CLOSE`).
    """

    comptime KIND_TEXT: UInt8 = 1
    comptime KIND_BINARY: UInt8 = 2
    comptime KIND_PING: UInt8 = 3
    comptime KIND_PONG: UInt8 = 4
    comptime KIND_CLOSE: UInt8 = 5

    var kind: UInt8
    var data: Bytes
    var close_code: UInt16
    var close_reason: String

    @inline(.always)
    def __init__(out self):
        self.kind = Self.KIND_TEXT
        self.data = Bytes()
        self.close_code = WsCloseCode.NORMAL
        self.close_reason = String()

    @inline(.always)
    def __init__(
        out self,
        kind: UInt8,
        var data: Bytes = Bytes(),
        close_code: UInt16 = WsCloseCode.NORMAL,
        var close_reason: String = String(),
    ):
        self.kind = kind
        self.data = data^
        self.close_code = close_code
        self.close_reason = close_reason^

    def __init__(out self, *, copy: Self):
        self.kind = copy.kind
        self.data = copy.data.copy()
        self.close_code = copy.close_code
        self.close_reason = copy.close_reason

    @staticmethod
    @inline(.always)
    def text(var s: String) -> Self:
        return Self(
            kind=Self.KIND_TEXT,
            data=Bytes.copy_from(s.as_bytes()),
        )

    @staticmethod
    @inline(.always)
    def text_static(s: StaticString) -> Self:
        return Self(kind=Self.KIND_TEXT, data=Bytes.from_static(s))

    @staticmethod
    @inline(.always)
    def text_bytes(var b: Bytes) -> Self:
        return Self(kind=Self.KIND_TEXT, data=b^)

    @staticmethod
    @inline(.always)
    def binary(var b: Bytes) -> Self:
        return Self(kind=Self.KIND_BINARY, data=b^)

    @staticmethod
    @inline(.always)
    def ping(var b: Bytes = Bytes()) -> Self:
        return Self(kind=Self.KIND_PING, data=b^)

    @staticmethod
    @inline(.always)
    def pong(var b: Bytes = Bytes()) -> Self:
        return Self(kind=Self.KIND_PONG, data=b^)

    @staticmethod
    @inline(.always)
    def close(
        code: UInt16 = WsCloseCode.NORMAL, var reason: String = String()
    ) -> Self:
        return Self(
            kind=Self.KIND_CLOSE,
            data=Bytes(),
            close_code=code,
            close_reason=reason^,
        )

    @inline(.always)
    def is_text(self) -> Bool:
        return self.kind == Self.KIND_TEXT

    @inline(.always)
    def is_binary(self) -> Bool:
        return self.kind == Self.KIND_BINARY

    @inline(.always)
    def is_ping(self) -> Bool:
        return self.kind == Self.KIND_PING

    @inline(.always)
    def is_pong(self) -> Bool:
        return self.kind == Self.KIND_PONG

    @inline(.always)
    def is_close(self) -> Bool:
        return self.kind == Self.KIND_CLOSE

    @inline(.always)
    def as_text(self) -> String:
        return String(unsafe_from_utf8=self.data.as_span())

    @inline(.always)
    def as_bytes(
        ref self,
    ) -> Span[UInt8, ImmOrigin(origin_of(self))]:
        return self.data.as_span().unsafe_origin_cast[
            ImmOrigin(origin_of(self))
        ]()

    def __eq__(self, other: Self) -> Bool:
        return (
            self.kind == other.kind
            and self.data == other.data
            and self.close_code == other.close_code
            and self.close_reason == other.close_reason
        )


# ===-----------------------------------------------------------------------===#
# Sans-I/O WsFrameCodec (Exposed via perno_web.spi & Unit Tests)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct WsCodecError(Copyable, Deinitable, Equatable, Movable, Send, Writable):
    """Protocol/UTF-8/size violation detected by `WsFrameCodec` with RFC 6455 close code.
    """

    var close_code: UInt16
    var web_code: WebErrorCode
    var message: StaticString

    def to_web_error(self) -> WebError:
        return WebError.simple(self.web_code, self.message)

    def __eq__(self, other: Self) -> Bool:
        return (
            self.close_code == other.close_code
            and self.web_code == other.web_code
            and self.message == other.message
        )

    def write_to(self, mut writer: Some[Writer]):
        writer.write("WsCodecError(", self.close_code, ", ", self.message, ")")


@inline(.always)
def _xor_mask_into(
    mut dst: BytesMut,
    src: Span[UInt8, _],
    m0: UInt8,
    m1: UInt8,
    m2: UInt8,
    m3: UInt8,
):
    """Portable 16-byte SIMD XOR masking/unmasking directly into `dst`."""
    var n = len(src)
    if n == 0:
        return
    var spare = dst.writable_spare_span(n)
    var sptr = src.unsafe_ptr()
    var dptr = spare.unsafe_ptr()
    var mask16 = SIMD[DType.uint8, 16](
        m0,
        m1,
        m2,
        m3,
        m0,
        m1,
        m2,
        m3,
        m0,
        m1,
        m2,
        m3,
        m0,
        m1,
        m2,
        m3,
    )
    var i = 0
    while i + 16 <= n:
        var v = sptr.unsafe_offset(i).unsafe_load[width=16]()
        dptr.unsafe_offset(i).unsafe_store(v ^ mask16)
        i += 16
    var mask4: Array[UInt8, 4] = [m0, m1, m2, m3]
    while i < n:
        dptr.unsafe_offset(i)[] = src[i] ^ mask4[i & 3]
        i += 1
    dst.commit_written(n)


struct WsFrameCodec(Deinitable, Movable):
    """Sans-I/O RFC 6455 frame encoder/decoder with fragmentation, masking, UTF-8, and cap enforcement.
    """

    var config: WsConfig
    var is_server: Bool
    var _rx: BytesMut
    var _frag_opcode: UInt8
    var _frag_buf: BytesMut
    var _payload_slab: BytesMut

    def __init__(
        out self,
        config: WsConfig = WsConfig(),
        is_server: Bool = True,
    ):
        self.config = config
        self.is_server = is_server
        self._rx = BytesMut(capacity=4096)
        self._frag_opcode = 0
        self._frag_buf = BytesMut()
        self._payload_slab = BytesMut(capacity=4096)

    @inline(.always)
    def buffered_len(self) -> Int:
        return len(self._rx)

    @inline(.always)
    def feed(mut self, data: Span[UInt8, _]):
        if len(data) > 0:
            self._rx.extend(data)

    def next_message(mut self) raises WsCodecError -> Optional[WsMessage]:
        """Decodes the next complete `WsMessage` (handling fragmentation and interleaved control frames).
        """
        while True:
            var avail = len(self._rx)
            if avail < 2:
                return None
            var sp = self._rx.as_span()
            var b0 = sp[0]
            var b1 = sp[1]

            var fin = (b0 & 0x80) != 0
            var rsv = b0 & 0x70
            var opcode = b0 & 0x0F
            var masked = (b1 & 0x80) != 0
            var len7 = Int(b1 & 0x7F)

            if rsv != 0:
                raise WsCodecError(
                    WsCloseCode.PROTOCOL_ERROR,
                    WebErrorCode.WS_PROTOCOL_ERROR,
                    "reserved RSV bits must be 0",
                )

            if not (
                opcode == WS_OPCODE_CONTINUATION
                or opcode == WS_OPCODE_TEXT
                or opcode == WS_OPCODE_BINARY
                or opcode == WS_OPCODE_CLOSE
                or opcode == WS_OPCODE_PING
                or opcode == WS_OPCODE_PONG
            ):
                raise WsCodecError(
                    WsCloseCode.PROTOCOL_ERROR,
                    WebErrorCode.WS_PROTOCOL_ERROR,
                    "unknown websocket opcode",
                )

            if self.is_server and not masked:
                raise WsCodecError(
                    WsCloseCode.PROTOCOL_ERROR,
                    WebErrorCode.WS_PROTOCOL_ERROR,
                    "client frame must be masked",
                )
            if (not self.is_server) and masked:
                raise WsCodecError(
                    WsCloseCode.PROTOCOL_ERROR,
                    WebErrorCode.WS_PROTOCOL_ERROR,
                    "server frame must not be masked",
                )

            var is_ctrl = opcode >= 0x8
            if is_ctrl:
                if not fin:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WebErrorCode.WS_PROTOCOL_ERROR,
                        "control frame must have FIN=1",
                    )
                if len7 > 125:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WebErrorCode.WS_PROTOCOL_ERROR,
                        "control frame payload exceeds 125 bytes",
                    )

            var hdr_len = 2
            var payload_len: Int = len7
            if len7 == 126:
                if avail < 4:
                    return None
                payload_len = (Int(sp[2]) << 8) | Int(sp[3])
                if payload_len < 126:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WebErrorCode.WS_PROTOCOL_ERROR,
                        "non-minimal 16-bit payload length",
                    )
                hdr_len = 4
            elif len7 == 127:
                if avail < 10:
                    return None
                if (sp[2] & 0x80) != 0:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WebErrorCode.WS_PROTOCOL_ERROR,
                        "64-bit payload length MSB must be 0",
                    )
                var u64_len: UInt64 = 0
                for j in range(8):
                    u64_len = (u64_len << 8) | UInt64(sp[2 + j])
                if u64_len < UInt64(65536):
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WebErrorCode.WS_PROTOCOL_ERROR,
                        "non-minimal 64-bit payload length",
                    )
                if u64_len > UInt64(self.config.max_frame_bytes):
                    raise WsCodecError(
                        WsCloseCode.MESSAGE_TOO_BIG,
                        WebErrorCode.WS_MESSAGE_TOO_BIG,
                        "websocket frame exceeds max_frame_bytes",
                    )
                payload_len = Int(u64_len)
                hdr_len = 10

            if payload_len > self.config.max_frame_bytes:
                raise WsCodecError(
                    WsCloseCode.MESSAGE_TOO_BIG,
                    WebErrorCode.WS_MESSAGE_TOO_BIG,
                    "websocket frame exceeds max_frame_bytes",
                )

            if not is_ctrl:
                if self._frag_opcode == 0:
                    if opcode == WS_OPCODE_CONTINUATION:
                        raise WsCodecError(
                            WsCloseCode.PROTOCOL_ERROR,
                            WebErrorCode.WS_PROTOCOL_ERROR,
                            "unexpected continuation frame",
                        )
                    if payload_len > self.config.max_message_bytes:
                        raise WsCodecError(
                            WsCloseCode.MESSAGE_TOO_BIG,
                            WebErrorCode.WS_MESSAGE_TOO_BIG,
                            "websocket message exceeds max_message_bytes",
                        )
                else:
                    if opcode != WS_OPCODE_CONTINUATION:
                        raise WsCodecError(
                            WsCloseCode.PROTOCOL_ERROR,
                            WebErrorCode.WS_PROTOCOL_ERROR,
                            (
                                "expected continuation frame before new data"
                                " message"
                            ),
                        )
                    if (
                        len(self._frag_buf) + payload_len
                        > self.config.max_message_bytes
                    ):
                        raise WsCodecError(
                            WsCloseCode.MESSAGE_TOO_BIG,
                            WebErrorCode.WS_MESSAGE_TOO_BIG,
                            (
                                "fragmented websocket message exceeds"
                                " max_message_bytes"
                            ),
                        )

            var mask_off = hdr_len
            if masked:
                hdr_len += 4
            if avail < hdr_len + payload_len:
                return None

            # Extract & unmask payload
            var mask0: UInt8 = 0
            var mask1: UInt8 = 0
            var mask2: UInt8 = 0
            var mask3: UInt8 = 0
            if masked:
                mask0 = sp[mask_off + 0]
                mask1 = sp[mask_off + 1]
                mask2 = sp[mask_off + 2]
                mask3 = sp[mask_off + 3]

            var payload: Bytes
            if payload_len == 0:
                payload = Bytes()
            else:
                self._payload_slab.clear()
                if self._payload_slab.spare_capacity() < payload_len:
                    self._payload_slab.reserve(payload_len)
                var raw_payload = sp.unsafe_subspan(
                    offset=hdr_len, length=payload_len
                )
                if not masked:
                    self._payload_slab.extend(raw_payload)
                else:
                    _xor_mask_into(
                        self._payload_slab,
                        raw_payload,
                        mask0,
                        mask1,
                        mask2,
                        mask3,
                    )
                payload = self._payload_slab.split_to(payload_len).freeze()

            self._rx.advance(hdr_len + payload_len)

            # Control frames (may interleave inside fragmented messages)
            if opcode == WS_OPCODE_PING:
                return Optional(WsMessage.ping(payload^))
            if opcode == WS_OPCODE_PONG:
                return Optional(WsMessage.pong(payload^))
            if opcode == WS_OPCODE_CLOSE:
                var plen = len(payload)
                if plen == 1:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WebErrorCode.WS_PROTOCOL_ERROR,
                        "close frame payload length cannot be 1",
                    )
                if plen == 0:
                    return Optional(
                        WsMessage.close(
                            WsCloseCode.NO_STATUS_RECEIVED, String()
                        )
                    )
                var psp = payload.as_span()
                var code = (UInt16(psp[0]) << 8) | UInt16(psp[1])
                if not WsCloseCode.is_valid_wire_code(code):
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WebErrorCode.WS_PROTOCOL_ERROR,
                        "invalid websocket close status code",
                    )
                var reason_sp = psp.unsafe_subspan(offset=2, length=plen - 2)
                if len(reason_sp) > 0 and not validate_utf8(reason_sp):
                    raise WsCodecError(
                        WsCloseCode.INVALID_PAYLOAD,
                        WebErrorCode.WS_INVALID_UTF8,
                        "invalid utf-8 in close reason",
                    )
                return Optional(
                    WsMessage.close(code, String(unsafe_from_utf8=reason_sp))
                )

            # Data frames
            if opcode == WS_OPCODE_TEXT or opcode == WS_OPCODE_BINARY:
                if fin:
                    if opcode == WS_OPCODE_TEXT and not validate_utf8(
                        payload.as_span()
                    ):
                        raise WsCodecError(
                            WsCloseCode.INVALID_PAYLOAD,
                            WebErrorCode.WS_INVALID_UTF8,
                            "invalid utf-8 in text frame",
                        )
                    var kind = (
                        WsMessage.KIND_TEXT if opcode
                        == WS_OPCODE_TEXT else WsMessage.KIND_BINARY
                    )
                    return Optional(WsMessage(kind=kind, data=payload^))
                self._frag_opcode = opcode
                self._frag_buf.clear()
                self._frag_buf.extend(payload)
                continue

            # WS_OPCODE_CONTINUATION
            self._frag_buf.extend(payload)
            if fin:
                var full = self._frag_buf.split_to(len(self._frag_buf)).freeze()
                var op = self._frag_opcode
                self._frag_opcode = 0
                if op == WS_OPCODE_TEXT and not validate_utf8(full.as_span()):
                    raise WsCodecError(
                        WsCloseCode.INVALID_PAYLOAD,
                        WebErrorCode.WS_INVALID_UTF8,
                        "invalid utf-8 in fragmented text message",
                    )
                var kind = (
                    WsMessage.KIND_TEXT if op
                    == WS_OPCODE_TEXT else WsMessage.KIND_BINARY
                )
                return Optional(WsMessage(kind=kind, data=full^))

    @staticmethod
    def encode_frame(
        mut out: BytesMut,
        fin: Bool,
        opcode: UInt8,
        payload: Span[UInt8, _],
        mask_key: Optional[Array[UInt8, 4]] = None,
    ) raises WsCodecError:
        """Encodes a single RFC 6455 frame into `out`."""
        var plen = len(payload)
        var is_ctrl = opcode >= 0x8
        if is_ctrl and (not fin or plen > 125):
            raise WsCodecError(
                WsCloseCode.PROTOCOL_ERROR,
                WebErrorCode.WS_PROTOCOL_ERROR,
                "invalid control frame",
            )
        var b0: UInt8 = (UInt8(0x80) if fin else UInt8(0x00)) | (opcode & 0x0F)
        out.push(b0)

        var mask_bit: UInt8 = UInt8(0x80) if Bool(mask_key) else UInt8(0x00)
        if plen <= 125:
            out.push(mask_bit | UInt8(plen))
        elif plen <= 65535:
            out.push(mask_bit | UInt8(126))
            out.push(UInt8((plen >> 8) & 0xFF))
            out.push(UInt8(plen & 0xFF))
        else:
            out.push(mask_bit | UInt8(127))
            var u64_len = UInt64(plen)
            for s in range(8):
                out.push(UInt8((u64_len >> UInt64((7 - s) * 8)) & 0xFF))

        if case .some(mk) = mask_key:
            out.push(mk[0])
            out.push(mk[1])
            out.push(mk[2])
            out.push(mk[3])
            _xor_mask_into(out, payload, mk[0], mk[1], mk[2], mk[3])
        else:
            out.extend(payload)

    @staticmethod
    def encode_message(
        mut out: BytesMut,
        msg: WsMessage,
        mask_key: Optional[Array[UInt8, 4]] = None,
    ) raises WsCodecError:
        """Encodes `WsMessage` as an RFC 6455 frame into `out`."""
        if msg.kind == WsMessage.KIND_TEXT:
            Self.encode_frame(
                out, True, WS_OPCODE_TEXT, msg.data.as_span(), mask_key
            )
        elif msg.kind == WsMessage.KIND_BINARY:
            Self.encode_frame(
                out, True, WS_OPCODE_BINARY, msg.data.as_span(), mask_key
            )
        elif msg.kind == WsMessage.KIND_PING:
            Self.encode_frame(
                out, True, WS_OPCODE_PING, msg.data.as_span(), mask_key
            )
        elif msg.kind == WsMessage.KIND_PONG:
            Self.encode_frame(
                out, True, WS_OPCODE_PONG, msg.data.as_span(), mask_key
            )
        elif msg.kind == WsMessage.KIND_CLOSE:
            if msg.close_code == WsCloseCode.NO_STATUS_RECEIVED:
                Self.encode_frame(
                    out,
                    True,
                    WS_OPCODE_CLOSE,
                    Span[UInt8, ImmStaticOrigin](),
                    mask_key,
                )
            else:
                if not WsCloseCode.is_valid_wire_code(msg.close_code):
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WebErrorCode.WS_PROTOCOL_ERROR,
                        "invalid close code",
                    )
                var rb = msg.close_reason.as_bytes()
                if len(rb) > 123:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WebErrorCode.WS_PROTOCOL_ERROR,
                        "close reason exceeds 123 bytes",
                    )
                var payload = List[UInt8](capacity=2 + len(rb))
                payload.append(UInt8((msg.close_code >> 8) & 0xFF))
                payload.append(UInt8(msg.close_code & 0xFF))
                for i in range(len(rb)):
                    payload.append(rb[i])
                Self.encode_frame(
                    out, True, WS_OPCODE_CLOSE, Span(payload), mask_key
                )


# ===-----------------------------------------------------------------------===#
# WebSocket, WsReadHalf, WsWriteHalf (Full-Duplex over UpgradedIo)
# ===-----------------------------------------------------------------------===#


def _write_ws_frame_to[
    I: Io,
    W: AnyType,
](
    mut stream: UpgradedIo,
    mut io: I,
    fin: Bool,
    opcode: UInt8,
    payload: Span[UInt8, _],
    stop_token: StopToken = StopToken(),
) raises WebError:
    _ = W
    var buf = BytesMut(capacity=14 + len(payload))
    try:
        WsFrameCodec.encode_frame(buf, fin, opcode, payload, None)
    except err:
        raise err.to_web_error()
    try:
        stream.write_all(io, buf.as_span(), stop_token=stop_token)
    except err:
        raise WebError.from_io_error(err, "websocket write failed")


struct WsReadHalf(Deinitable, Movable):
    """Read half of a split full-duplex `WebSocket` wrapping `UpgradedReadHalf`.
    """

    var _half: UpgradedReadHalf
    var _codec: WsFrameCodec
    var _stop_token: StopToken
    var _closed: Bool
    var _read_buf: List[UInt8]

    def __init__(
        out self,
        var half: UpgradedReadHalf,
        config: WsConfig,
        stop_token: StopToken = StopToken(),
    ):
        self._half = half^
        self._codec = WsFrameCodec(config=config, is_server=True)
        self._stop_token = stop_token.copy()
        self._closed = False
        self._read_buf = List[UInt8](capacity=4096)
        self._read_buf.resize(4096, UInt8(0))

    def __init__(
        out self,
        var half: UpgradedReadHalf,
        config: WsConfig,
        stop_token: StopToken,
        var read_buf: List[UInt8],
    ):
        self._half = half^
        self._codec = WsFrameCodec(config=config, is_server=True)
        self._stop_token = stop_token.copy()
        self._closed = False
        self._read_buf = read_buf^
        if len(self._read_buf) < 4096:
            self._read_buf.resize(4096, UInt8(0))

    def __init__(out self, *, deinit move: Self):
        self._half = move._half^
        self._codec = move._codec^
        self._stop_token = move._stop_token^
        self._closed = move._closed
        self._read_buf = move._read_buf^

    def recv[I: Io](mut self, mut io: I) raises WebError -> Optional[WsMessage]:
        """Reads and decodes the next WebSocket message from `UpgradedReadHalf`.
        """
        var tok = self._stop_token.copy()
        return self.recv_with(io, None, tok)

    def recv_with[
        I: Io
    ](
        mut self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises WebError -> Optional[WsMessage]:
        """Reads the next WebSocket message with bounded `timeout` and `stop_token`.
        """
        if self._closed:
            return None
        var eff_stop = (
            stop_token.copy() if stop_token.stop_possible() else self._stop_token.copy()
        )
        var deadline_ns: Optional[UInt64] = None
        if case .some(dur) = timeout:
            deadline_ns = Optional(io.io_now_ns() + dur.as_ns())
        while True:
            try:
                var msg_opt = self._codec.next_message()
                if msg_opt:
                    var msg = msg_opt.unsafe_take()
                    if msg.is_close():
                        self._closed = True
                    return Optional(msg^)
            except err:
                self._closed = True
                raise err.to_web_error()

            if eff_stop.stop_requested() or self._stop_token.stop_requested():
                self._closed = True
                return None

            var rem_tmo: Optional[Duration] = None
            if case .some(dl) = deadline_ns:
                var now = io.io_now_ns()
                if now >= dl:
                    raise WebError.simple(
                        WebErrorCode.TIMEOUT, "websocket read timed out"
                    )
                rem_tmo = Optional(Duration.ns(dl - now))

            var n: Int
            try:
                n = self._half.read_with(
                    io, Span(self._read_buf), rem_tmo, eff_stop
                )
            except err:
                if err == IoError.STOPPED or err == IoError.CANCELED:
                    self._closed = True
                    return None
                if err == IoError.TIMED_OUT:
                    raise WebError.simple(
                        WebErrorCode.TIMEOUT, "websocket read timed out"
                    )
                self._closed = True
                raise WebError.from_io_error(err, "websocket read failed")
            if n <= 0:
                self._closed = True
                return None
            self._codec.feed(
                Span(self._read_buf).unsafe_subspan(offset=0, length=n)
            )

    def close[I: Io](deinit self, mut io: I) raises WebError:
        try:
            self._half^.close(io)
        except err:
            raise WebError.from_io_error(
                err, "websocket read half close failed"
            )

    def abort[I: Io](deinit self, mut io: I):
        self._half^.abort(io)


struct WsWriteHalf(Deinitable, Movable):
    """Write half of a split full-duplex `WebSocket` wrapping `UpgradedWriteHalf`.
    """

    var _half: UpgradedWriteHalf
    var _config: WsConfig
    var _close_sent: Bool
    var _tx_buf: BytesMut

    def __init__(
        out self,
        var half: UpgradedWriteHalf,
        config: WsConfig = WsConfig(),
    ):
        self._half = half^
        self._config = config
        self._close_sent = False
        self._tx_buf = BytesMut(capacity=4096)

    def __init__(
        out self,
        var half: UpgradedWriteHalf,
        config: WsConfig,
        var tx_buf: BytesMut,
    ):
        self._half = half^
        self._config = config
        self._close_sent = False
        self._tx_buf = tx_buf^

    def __init__(out self, *, deinit move: Self):
        self._half = move._half^
        self._config = move._config
        self._close_sent = move._close_sent
        self._tx_buf = move._tx_buf^

    def _send_frame_raw[
        I: Io
    ](
        mut self,
        mut io: I,
        fin: Bool,
        opcode: UInt8,
        payload: Span[UInt8, _],
        stop_token: StopToken = StopToken(),
    ) raises WebError:
        self._tx_buf.clear()
        var need = 14 + len(payload)
        if self._tx_buf.spare_capacity() < need:
            self._tx_buf.reserve(need)
        try:
            WsFrameCodec.encode_frame(self._tx_buf, fin, opcode, payload, None)
        except err:
            raise err.to_web_error()
        try:
            self._half.write_all(
                io, self._tx_buf.as_span(), stop_token=stop_token
            )
        except err:
            raise WebError.from_io_error(err, "websocket write failed")

    def send[
        I: Io
    ](
        mut self,
        mut io: I,
        msg: WsMessage,
        stop_token: StopToken = StopToken(),
    ) raises WebError:
        self._tx_buf.clear()
        var need = 14 + len(msg.data)
        if self._tx_buf.spare_capacity() < need:
            self._tx_buf.reserve(need)
        try:
            WsFrameCodec.encode_message(self._tx_buf, msg, None)
        except err:
            raise err.to_web_error()
        if msg.is_close():
            self._close_sent = True
        try:
            self._half.write_all(
                io, self._tx_buf.as_span(), stop_token=stop_token
            )
        except err:
            raise WebError.from_io_error(err, "websocket write failed")

    @inline(.always)
    def send_text[I: Io](mut self, mut io: I, text: StringSpan) raises WebError:
        self._send_frame_raw(io, True, WS_OPCODE_TEXT, text.as_bytes())

    @inline(.always)
    def send_binary[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises WebError:
        self._send_frame_raw(io, True, WS_OPCODE_BINARY, data)

    @inline(.always)
    def send_ping[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WebError:
        self._send_frame_raw(io, True, WS_OPCODE_PING, data)

    @inline(.always)
    def send_pong[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WebError:
        self._send_frame_raw(io, True, WS_OPCODE_PONG, data)

    def close_frame[
        I: Io
    ](
        mut self,
        mut io: I,
        code: UInt16 = WsCloseCode.NORMAL,
        reason: StringSpan = "",
    ) raises WebError:
        if not self._close_sent:
            self.send(io, WsMessage.close(code, String(reason)))

    def close[I: Io](deinit self, mut io: I) raises WebError:
        try:
            self._half^.close(io)
        except err:
            raise WebError.from_io_error(
                err, "websocket write half close failed"
            )

    def abort[I: Io](deinit self, mut io: I):
        self._half^.abort(io)


struct WebSocket(Deinitable, Movable):
    """RFC 6455 WebSocket session over `perno_http.UpgradedIo` (supports `into_split()`).
    """

    var _stream: Optional[UpgradedIo]
    var _codec: WsFrameCodec
    var _config: WsConfig
    var _stop_token: StopToken
    var _protocol: Optional[String]
    var _close_sent: Bool
    var _close_received: Bool
    var _read_buf: List[UInt8]
    var _tx_buf: BytesMut

    def __init__(
        out self,
        var stream: UpgradedIo,
        config: WsConfig = WsConfig(),
        stop_token: StopToken = StopToken(),
        var protocol: Optional[String] = None,
    ):
        self._stream = Optional(stream^)
        self._codec = WsFrameCodec(config=config, is_server=True)
        self._config = config
        self._stop_token = stop_token.copy()
        self._protocol = protocol^
        self._close_sent = False
        self._close_received = False
        self._read_buf = List[UInt8](capacity=4096)
        self._read_buf.resize(4096, UInt8(0))
        self._tx_buf = BytesMut(capacity=4096)

    def __init__(out self, *, deinit move: Self):
        self._stream = move._stream^
        self._codec = move._codec^
        self._config = move._config
        self._stop_token = move._stop_token^
        self._protocol = move._protocol^
        self._close_sent = move._close_sent
        self._close_received = move._close_received
        self._read_buf = move._read_buf^
        self._tx_buf = move._tx_buf^

    @inline(.always)
    def protocol(ref self) -> ref[self] Optional[String]:
        return self._protocol

    @inline(.always)
    def is_tls(self) -> Bool:
        if case .some(ref s) = self._stream:
            return s.is_tls()
        return False

    def _send_frame_raw[
        I: Io
    ](
        mut self,
        mut io: I,
        fin: Bool,
        opcode: UInt8,
        payload: Span[UInt8, _],
    ) raises WebError:
        if not self._stream:
            raise WebError.simple(WebErrorCode.IO, "websocket closed")
        self._tx_buf.clear()
        var need = 14 + len(payload)
        if self._tx_buf.spare_capacity() < need:
            self._tx_buf.reserve(need)
        try:
            WsFrameCodec.encode_frame(self._tx_buf, fin, opcode, payload, None)
        except err:
            raise err.to_web_error()
        try:
            self._stream.value().write_all(
                io, self._tx_buf.as_span(), stop_token=self._stop_token
            )
        except err:
            raise WebError.from_io_error(err, "websocket write failed")

    def _send_close_code_best_effort[I: Io](mut self, mut io: I, code: UInt16):
        if self._close_sent or not self._stream:
            return
        self._close_sent = True
        self._tx_buf.clear()
        if self._tx_buf.spare_capacity() < 8:
            self._tx_buf.reserve(8)
        try:
            var payload: Array[UInt8, 2] = [
                UInt8((code >> 8) & 0xFF),
                UInt8(code & 0xFF),
            ]
            WsFrameCodec.encode_frame(
                self._tx_buf, True, WS_OPCODE_CLOSE, Span(payload), None
            )
            self._stream.value().write_all(io, self._tx_buf.as_span())
        except:
            pass

    def _close_stream_quiet[I: Io](mut self, mut io: I):
        if self._stream:
            var st = self._stream.unsafe_take()
            try:
                st^.close(io)
            except:
                pass

    def recv[I: Io](mut self, mut io: I) raises WebError -> Optional[WsMessage]:
        """Receives the next WebSocket message (auto-ponging `PING` if `auto_pong=True` and echoing `CLOSE`).
        """
        var tok = self._stop_token.copy()
        return self.recv_with(io, None, tok)

    def recv_with[
        I: Io
    ](
        mut self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises WebError -> Optional[WsMessage]:
        """Receives the next WebSocket message with bounded `timeout` and `stop_token`.
        """
        if self._close_received or not self._stream:
            return None
        var eff_stop = (
            stop_token.copy() if stop_token.stop_possible() else self._stop_token.copy()
        )
        var deadline_ns: Optional[UInt64] = None
        if case .some(dur) = timeout:
            deadline_ns = Optional(io.io_now_ns() + dur.as_ns())
        while True:
            var msg_opt: Optional[WsMessage]
            try:
                msg_opt = self._codec.next_message()
            except err:
                self._close_received = True
                self._send_close_code_best_effort(io, err.close_code)
                self._close_stream_quiet(io)
                raise err.to_web_error()
            if msg_opt:
                var msg = msg_opt.unsafe_take()
                if msg.is_ping() and self._config.auto_pong:
                    self._send_frame_raw(
                        io, True, WS_OPCODE_PONG, msg.data.as_span()
                    )
                elif msg.is_close():
                    self._close_received = True
                    if not self._close_sent:
                        var echo_code = (
                            WsCloseCode.NORMAL if msg.close_code
                            == WsCloseCode.NO_STATUS_RECEIVED else msg.close_code
                        )
                        self._send_close_code_best_effort(io, echo_code)
                return Optional(msg^)

            if eff_stop.stop_requested() or self._stop_token.stop_requested():
                return None

            var rem_tmo: Optional[Duration] = None
            if case .some(dl) = deadline_ns:
                var now = io.io_now_ns()
                if now >= dl:
                    raise WebError.simple(
                        WebErrorCode.TIMEOUT, "websocket read timed out"
                    )
                rem_tmo = Optional(Duration.ns(dl - now))

            var n: Int
            try:
                n = self._stream.value().read_with(
                    io, Span(self._read_buf), rem_tmo, eff_stop
                )
            except err:
                if err == IoError.STOPPED or err == IoError.CANCELED:
                    return None
                if err == IoError.TIMED_OUT:
                    raise WebError.simple(
                        WebErrorCode.TIMEOUT, "websocket read timed out"
                    )
                raise WebError.from_io_error(err, "websocket read failed")
            if n <= 0:
                return None
            self._codec.feed(
                Span(self._read_buf).unsafe_subspan(offset=0, length=n)
            )

    def send[I: Io](mut self, mut io: I, msg: WsMessage) raises WebError:
        """Sends an unmasked server `WsMessage`."""
        if not self._stream:
            raise WebError.simple(WebErrorCode.IO, "websocket closed")
        self._tx_buf.clear()
        var need = 14 + len(msg.data)
        if self._tx_buf.spare_capacity() < need:
            self._tx_buf.reserve(need)
        try:
            WsFrameCodec.encode_message(self._tx_buf, msg, None)
        except err:
            raise err.to_web_error()
        if msg.is_close():
            self._close_sent = True
        try:
            self._stream.value().write_all(
                io, self._tx_buf.as_span(), stop_token=self._stop_token
            )
        except err:
            raise WebError.from_io_error(err, "websocket write failed")

    @inline(.always)
    def send_text[I: Io](mut self, mut io: I, text: StringSpan) raises WebError:
        self._send_frame_raw(io, True, WS_OPCODE_TEXT, text.as_bytes())

    @inline(.always)
    def send_binary[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises WebError:
        self._send_frame_raw(io, True, WS_OPCODE_BINARY, data)

    @inline(.always)
    def send_ping[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WebError:
        self._send_frame_raw(io, True, WS_OPCODE_PING, data)

    @inline(.always)
    def send_pong[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WebError:
        self._send_frame_raw(io, True, WS_OPCODE_PONG, data)

    def close[
        I: Io
    ](
        deinit self,
        mut io: I,
        code: UInt16 = WsCloseCode.NORMAL,
        reason: StringSpan = "",
    ) raises WebError:
        """Initiates/completes the RFC 6455 close handshake with bounded peer-ack wait and closes `UpgradedIo`.
        """
        var stream_opt = self._stream^
        var codec = self._codec^
        var cfg = self._config
        var stop_tok = self._stop_token^
        var close_sent = self._close_sent
        var close_received = self._close_received
        var read_buf = self._read_buf^
        var tx_buf = self._tx_buf^
        _ = self._protocol^

        if not stream_opt:
            return
        var stream = stream_opt.unsafe_take()

        if not close_sent:
            tx_buf.clear()
            var need = 14 + reason.byte_length()
            if tx_buf.spare_capacity() < need:
                tx_buf.reserve(need)
            try:
                WsFrameCodec.encode_message(
                    tx_buf, WsMessage.close(code, String(reason)), None
                )
            except err:
                stream^.abort(io)
                raise err.to_web_error()
            try:
                stream.write_all(
                    io,
                    tx_buf.as_span(),
                    timeout=Optional(cfg.close_timeout),
                    stop_token=stop_tok,
                )
            except:
                stream^.abort(io)
                return

        if not close_received and not stop_tok.stop_requested():
            var deadline_ns = io.io_now_ns() + cfg.close_timeout.as_ns()
            if len(read_buf) < 1024:
                read_buf.resize(1024, UInt8(0))
            var rounds = 0
            while not close_received and rounds < 32:
                rounds += 1
                var now = io.io_now_ns()
                if now >= deadline_ns or stop_tok.stop_requested():
                    break
                try:
                    var m_opt = codec.next_message()
                    if m_opt:
                        if m_opt.unsafe_take().is_close():
                            break
                        continue
                except:
                    break
                var rem_ns = deadline_ns - now
                var n: Int
                try:
                    n = stream.read_with(
                        io,
                        Span(read_buf),
                        timeout=Optional(Duration.ns(rem_ns)),
                        stop_token=stop_tok,
                    )
                except:
                    break
                if n <= 0:
                    break
                codec.feed(Span(read_buf).unsafe_subspan(offset=0, length=n))

        try:
            stream^.close(io, Optional(cfg.close_timeout))
        except err:
            raise WebError.from_io_error(err, "websocket stream close failed")

    def abort[I: Io](deinit self, mut io: I):
        var stream_opt = self._stream^
        if stream_opt:
            var st = stream_opt.unsafe_take()
            st^.abort(io)

    def into_split[
        I: Io
    ](deinit self, mut io: I) raises WebError -> Tuple[WsReadHalf, WsWriteHalf]:
        """Splits `WebSocket` into full-duplex `(WsReadHalf, WsWriteHalf)` via slab-backed `UpgradedIo.into_split(io)` (`alloc_spy == 0`).
        """
        var stream_opt = self._stream^
        if not stream_opt:
            raise WebError.simple(WebErrorCode.IO, "websocket closed")
        var stream = stream_opt.unsafe_take()
        var r_up: UpgradedReadHalf
        var w_up: UpgradedWriteHalf
        try:
            r_up, w_up = stream^.into_split(io)
        except err:
            raise WebError.from_io_error(
                err, "failed to split websocket stream"
            )
        var rh = WsReadHalf(
            r_up^, self._config, self._stop_token, self._read_buf^
        )
        # Preserve any already-fed bytes inside _codec._rx
        if len(self._codec._rx) > 0:
            rh._codec.feed(self._codec._rx.as_span())
        var wh = WsWriteHalf(w_up^, self._config, self._tx_buf^)
        return (rh^, wh^)


# ===-----------------------------------------------------------------------===#
# WebSocketUpgrade (FromRequest + Handshake Validation + WebUpgradeSlot)
# ===-----------------------------------------------------------------------===#


def _header_contains_token_ci(
    headers: HeaderMap, id: HeaderId, token_lower: StaticString
) -> Bool:
    var vals = List[Bytes]()
    headers.get_all_into(id, vals)
    for v_idx in range(len(vals)):
        var sp = vals[v_idx].as_span()
        var n = len(sp)
        var pos = 0
        while pos <= n:
            var comma = pos
            while comma < n and sp[comma] != UInt8(ord(",")):
                comma += 1
            var part = trim_ows(
                sp.unsafe_subspan(offset=pos, length=comma - pos)
            )
            if ascii_eq_ignore_case(part, token_lower):
                return True
            pos = comma + 1
    return False


struct _WsThinUpgradeBox(Deinitable, Movable, Send):
    var callback: def(mut WebIo, var WebSocket) thin raises -> None
    var config: WsConfig
    var protocol: Optional[String]

    def __init__(
        out self,
        callback: def(mut WebIo, var WebSocket) thin raises -> None,
        config: WsConfig,
        var protocol: Optional[String],
    ):
        self.callback = callback
        self.config = config
        self.protocol = protocol^

    def into_parts(
        deinit self,
    ) -> Tuple[
        def(
            mut WebIo, var WebSocket
        ) thin raises -> None, WsConfig, Optional[String],
    ]:
        return (self.callback, self.config, self.protocol^)


def _ws_thin_run(
    raw_ctx: MutOpaquePointer[MutUntrackedOrigin],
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
    var cb, cfg, proto = box^.into_parts()
    var ws = WebSocket(upgraded^, cfg, stop_token, proto^)
    cb(wio, ws^)


def _ws_thin_drop(raw_ctx: MutOpaquePointer[MutUntrackedOrigin]):
    var p = raw_ctx.unsafe_bitcast[_WsThinUpgradeBox]()
    _ = p.unsafe_take_pointee()
    dealloc(
        Allocation[_WsThinUpgradeBox](
            unsafe_owned_ptr=p, layout=Layout[_WsThinUpgradeBox].single()
        )
    )


struct _WsStateUpgradeBox[S: Send & Deinitable](Deinitable, Movable, Send):
    var state: Self.S
    var callback: def(mut WebIo, var WebSocket, var Self.S) thin raises -> None
    var config: WsConfig
    var protocol: Optional[String]

    def __init__(
        out self,
        var state: Self.S,
        callback: def(mut WebIo, var WebSocket, var Self.S) thin raises -> None,
        config: WsConfig,
        var protocol: Optional[String],
    ):
        self.state = state^
        self.callback = callback
        self.config = config
        self.protocol = protocol^

    def into_parts(
        deinit self,
    ) -> Tuple[
        Self.S,
        def(mut WebIo, var WebSocket, var Self.S) thin raises -> None,
        WsConfig,
        Optional[String],
    ]:
        return (self.state^, self.callback, self.config, self.protocol^)


def _ws_state_run[
    S: Send & Deinitable
](
    raw_ctx: MutOpaquePointer[MutUntrackedOrigin],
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
    var st, cb, cfg, proto = box^.into_parts()
    var ws = WebSocket(upgraded^, cfg, stop_token, proto^)
    cb(wio, ws^, st^)


def _ws_state_drop[
    S: Send & Deinitable
](raw_ctx: MutOpaquePointer[MutUntrackedOrigin]):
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

    def __init__(
        out self,
        var callback: Self.F,
        config: WsConfig,
        var protocol: Optional[String],
    ):
        self.callback = callback^
        self.config = config
        self.protocol = protocol^

    def into_parts(
        deinit self,
    ) -> Tuple[Self.F, WsConfig, Optional[String]]:
        return (self.callback^, self.config, self.protocol^)


def _ws_send_fn_run[
    F: def(mut WebIo, var WebSocket) raises -> None
](
    raw_ctx: MutOpaquePointer[MutUntrackedOrigin],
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
    var cb, cfg, proto = box^.into_parts()
    var ws = WebSocket(upgraded^, cfg, stop_token, proto^)
    cb(wio, ws^)


def _ws_send_fn_drop[
    F: def(mut WebIo, var WebSocket) raises -> None
](raw_ctx: MutOpaquePointer[MutUntrackedOrigin]):
    var p = raw_ctx.unsafe_bitcast[_WsSendFnBox[F]]()
    _ = p.unsafe_take_pointee()
    dealloc(
        Allocation[_WsSendFnBox[F]](
            unsafe_owned_ptr=p, layout=Layout[_WsSendFnBox[F]].single()
        )
    )


struct WebSocketUpgrade(Deinitable, FromRequest, Movable, Send):
    """`FromRequest` extractor validating an RFC 6455 HTTP/1.1 WebSocket upgrade handshake.
    """

    var config: WsConfig
    var key: String
    var accept: String
    var requested_protocols: List[String]
    var selected_protocol: Optional[String]
    var _upgrade_slot: Optional[WebUpgradeSlot]

    def __init__(
        out self,
        var key: String,
        var accept: String,
        var requested_protocols: List[String] = List[String](),
        config: WsConfig = WsConfig(),
        var upgrade_slot: Optional[WebUpgradeSlot] = None,
    ):
        self.config = config
        self.key = key^
        self.accept = accept^
        self.requested_protocols = requested_protocols^
        self.selected_protocol = None
        self._upgrade_slot = upgrade_slot^

    def __init__(out self, *, deinit move: Self):
        self.config = move.config
        self.key = move.key^
        self.accept = move.accept^
        self.requested_protocols = move.requested_protocols^
        self.selected_protocol = move.selected_protocol^
        self._upgrade_slot = move._upgrade_slot^

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        _ = io
        body^.abort()

        if (
            parts.version == Version.HTTP_2_0
            or parts.version != Version.HTTP_1_1
        ):
            raise Rejection.simple(
                StatusCode.UPGRADE_REQUIRED,
                WebErrorCode.UPGRADE_REQUIRED,
                "websocket upgrade requires HTTP/1.1",
            )
        if parts.method != Method.GET:
            raise Rejection.bad_request(
                "websocket upgrade requires GET",
                WebErrorCode.WS_HANDSHAKE_FAILED,
            )

        if not _header_contains_token_ci(
            parts.headers, HeaderId.CONNECTION, "upgrade"
        ):
            raise Rejection.bad_request(
                "missing Connection: upgrade header",
                WebErrorCode.WS_HANDSHAKE_FAILED,
            )

        var upgrade_ok = False
        if case .some(up_sp) = parts.headers.get_span(HeaderId.UPGRADE):
            upgrade_ok = ascii_eq_ignore_case(trim_ows(up_sp), "websocket")
        if not upgrade_ok:
            raise Rejection.bad_request(
                "missing Upgrade: websocket header",
                WebErrorCode.WS_HANDSHAKE_FAILED,
            )

        var ver_ok = False
        if case .some(ver_sp) = parts.headers.get_span(
            HeaderId.SEC_WEBSOCKET_VERSION
        ):
            ver_ok = trim_ows(ver_sp) == "13".as_bytes()
        if not ver_ok:
            raise Rejection.bad_request(
                "expected Sec-WebSocket-Version: 13",
                WebErrorCode.WS_HANDSHAKE_FAILED,
            )

        var key_str: String
        if case .some(k_sp) = parts.headers.get_span(
            HeaderId.SEC_WEBSOCKET_KEY
        ):
            var k_trim = trim_ows(k_sp)
            if len(k_trim) != 24:
                raise Rejection.bad_request(
                    "invalid Sec-WebSocket-Key length",
                    WebErrorCode.WS_HANDSHAKE_FAILED,
                )
            var decoded: List[UInt8]
            try:
                decoded = base64_decode(k_trim)
            except:
                raise Rejection.bad_request(
                    "invalid Sec-WebSocket-Key base64",
                    WebErrorCode.WS_HANDSHAKE_FAILED,
                )
            if len(decoded) != 16:
                raise Rejection.bad_request(
                    "Sec-WebSocket-Key must decode to 16 bytes",
                    WebErrorCode.WS_HANDSHAKE_FAILED,
                )
            key_str = String(unsafe_from_utf8=k_trim)
        else:
            raise Rejection.bad_request(
                "missing Sec-WebSocket-Key header",
                WebErrorCode.WS_HANDSHAKE_FAILED,
            )

        var accept = compute_ws_accept(key_str.as_bytes())

        var protos = List[String]()
        var proto_vals = List[Bytes]()
        parts.headers.get_all_into(HeaderId.SEC_WEBSOCKET_PROTOCOL, proto_vals)
        for vi in range(len(proto_vals)):
            var psp = proto_vals[vi].as_span()
            var n = len(psp)
            var pos = 0
            while pos <= n:
                var comma = pos
                while comma < n and psp[comma] != UInt8(ord(",")):
                    comma += 1
                var tok = trim_ows(
                    psp.unsafe_subspan(offset=pos, length=comma - pos)
                )
                if len(tok) > 0 and validate_utf8(tok):
                    protos.append(String(unsafe_from_utf8=tok))
                pos = comma + 1

        var slot = WebUpgradeSlot()
        _ = parts.extensions.insert(slot.copy())
        return Self(
            key=key_str^,
            accept=accept^,
            requested_protocols=protos^,
            upgrade_slot=Optional(slot^),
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

    def _build_101_response(self, var payload: WebUpgradePayload) -> Response:
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.UPGRADE,
            Bytes(),
            Bytes.from_static("websocket"),
        )
        hdrs.append_validated(
            HeaderId.CONNECTION,
            Bytes(),
            Bytes.from_static("Upgrade"),
        )
        hdrs.append_validated(
            HeaderId.SEC_WEBSOCKET_ACCEPT,
            Bytes(),
            Bytes.copy_from(self.accept.as_bytes()),
        )
        if case .some(ref proto) = self.selected_protocol:
            try:
                hdrs.append(
                    HeaderId.SEC_WEBSOCKET_PROTOCOL,
                    Bytes.copy_from(proto.as_bytes()),
                )
            except:
                pass
        if case .some(ref slot) = self._upgrade_slot:
            slot.set(payload^)
        return Response(
            status=StatusCode.SWITCHING_PROTOCOLS,
            headers=hdrs^,
            body=Body.empty(),
        )

    def on_upgrade(
        deinit self,
        callback: def(mut WebIo, var WebSocket) thin raises -> None,
    ) -> Response:
        """Upgrades the HTTP/1.1 connection using a zero-capture `thin` WebSocket handler.
        """
        var a = alloc(Layout[_WsThinUpgradeBox].single())
        var ptr = a^.unsafe_leak()
        ptr.unsafe_write(
            _WsThinUpgradeBox(
                callback, self.config, self.selected_protocol.copy()
            )
        )
        var payload = WebUpgradePayload(
            ptr.unsafe_bitcast[NoneType](),
            _ws_thin_run,
            Optional[def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None](
                _ws_thin_drop
            ),
        )
        return self._build_101_response(payload^)

    def on_upgrade[
        S: Send & Deinitable,
    ](
        deinit self,
        var state: S,
        callback: def(mut WebIo, var WebSocket, var S) thin raises -> None,
    ) -> Response:
        """Upgrades the HTTP/1.1 connection with explicitly `Send` state `S`."""
        var a = alloc(Layout[_WsStateUpgradeBox[S]].single())
        var ptr = a^.unsafe_leak()
        ptr.unsafe_write(
            _WsStateUpgradeBox[S](
                state^, callback, self.config, self.selected_protocol.copy()
            )
        )
        var payload = WebUpgradePayload(
            ptr.unsafe_bitcast[NoneType](),
            _ws_state_run[S],
            Optional[def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None](
                _ws_state_drop[S]
            ),
        )
        return self._build_101_response(payload^)

    def on_upgrade_send[
        F: def(mut WebIo, var WebSocket) raises -> None,
    ](deinit self, var callback: F) -> Response where (
        is_structurally_send[F]()
    ) else ("WebSocket on_upgrade callback captures must be Send-safe"):
        """Upgrades the connection with a structurally `Send`-verified closure.
        """
        var a = alloc(Layout[_WsSendFnBox[F]].single())
        var ptr = a^.unsafe_leak()
        ptr.unsafe_write(
            _WsSendFnBox[F](
                callback^, self.config, self.selected_protocol.copy()
            )
        )
        var payload = WebUpgradePayload(
            ptr.unsafe_bitcast[NoneType](),
            _ws_send_fn_run[F],
            Optional[def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None](
                _ws_send_fn_drop[F]
            ),
        )
        return self._build_101_response(payload^)
