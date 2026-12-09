"""Perno-Web — Production-ready, zero-alloc core web framework in pure Mojo.

Built on Perno, Perno-TLS, and Perno-HTTP (`==1.3.0.dev2026120805`).

### Three-Tier API Stability
- **Tier 1 (`perno_web`)**: Curated application prelude (`55` symbols, gated
  `<= 55`) — `App`, `Router`, `RouteMeta`, `MethodFilter`, `WebContext`,
  `RequestParts`, `serve`, `serve_tls`, `WebError`, `WebErrorCode`,
  `Rejection`, `IntoResponse`, `Html`, `Redirect`, `FromRequestParts`,
  `FromRequest`, `Path`, `Query`, `Headers`, `Cookies`, `State`, `StateRef`,
  `ShardState`, `Extension`, `ConnInfo`, `Json`, `Form`, `Multipart`,
  `UploadedFile`, `RawBytes`, `Text`, `WebSocketUpgrade`, `WebSocket`,
  `WsMessage`, `WsCloseCode`, `WsConfig`, `Sse`, `SseEvent`, `SseSender`,
  `Cookie`, `CookieJar`, `SameSite`, `RequestId`, `ServeDir`, `ServeFile`,
  `CorsLayer`, `RequestIdLayer`, `CompressionLayer`, `DecompressionLayer`,
  `BodyLimitLayer`, `SecurityHeadersLayer`, `TimeoutLayer`, `Request`,
  `Response`, and `StatusCode`.
- **Tier 2 (`perno_web.spi`)**: Sans-I/O codecs, `RadixTree`, `PathParams`,
  `WebLimitsConfig`, `PathSecurity`, `MimeType`, `ResponseScratchPool`,
  `LocalRc`, `WebUpgradeHandler`, `WebIo`, `WsFrameCodec`, `MultipartParser`,
  `DeflateEncoder`/`GzipDecoder`, `JsonWriter`/`JsonReader`, `TraceLayer`, etc.
- **Tier 3 (`perno_web.experimental`)**: Evolving previews (`WebRuntimeStats`,
  `OpenApiRouteCatalog`, `OpenApiRouteEntry`).
- **Internal (`perno_web._compat`)**: Isolated Mojo nightly shims.
"""

from perno_http.request import Request
from perno_http.response import Response
from perno_http.status import StatusCode
from perno_web.compression import CompressionLayer, DecompressionLayer
from perno_web.cookies import Cookie, CookieJar, Cookies, SameSite
from perno_web.error import IntoResponse, Rejection, WebError, WebErrorCode
from perno_web.extract import (
    ConnInfo,
    Extension,
    FromRequest,
    FromRequestParts,
    Headers,
    Path,
    Query,
    RawBytes,
    RequestParts,
    ShardState,
    State,
    StateRef,
    Text,
)
from perno_web.form_multipart import Form, Multipart, UploadedFile
from perno_web.json import Json
from perno_web.middleware import (
    BodyLimitLayer,
    CorsLayer,
    RequestId,
    RequestIdLayer,
    SecurityHeadersLayer,
    TimeoutLayer,
)
from perno_web.response import Html, Redirect
from perno_web.router import App, MethodFilter, RouteMeta, Router, WebContext
from perno_web.server import serve, serve_tls
from perno_web.sse import Sse, SseEvent, SseSender
from perno_web.static_files import ServeDir, ServeFile
from perno_web.ws import (
    WebSocket,
    WebSocketUpgrade,
    WsCloseCode,
    WsConfig,
    WsMessage,
)
