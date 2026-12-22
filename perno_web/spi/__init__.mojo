"""Tier-2 Systems & Sans-I/O Interface (`perno_web.spi`).

Exports low-level routers, scratch pools, Sans-I/O parsers/encoders,
OpenAPI 3.1 schema traits & `SchemaRegistry`, shared NDJSON framing
(`NdjsonLineReader`, `is_ndjson_content_type`), async multipart `SpoolFile`,
WebSocket / compression compatibility re-exports, and server upgrade hooks.
"""

from perno_web._compat import (
    PERNO_WEB_VERSION,
    TESTED_MOJO_MIN_VERSION,
    TESTED_MOJO_SNAPSHOT,
)
from perno_web._openapi_schema import (
    OPENAPI_DEFAULT_MAX_DEPTH,
    OpenApiInput,
    OpenApiOutput,
    OpenApiParam,
    OpenApiSchema,
    RouteSchema,
    RouteSchemaFn,
    SchemaRegistry,
)
from perno_web._task_box import (
    TrackedTaskBox,
    spawn_tracked_task,
    spawn_tracked_task_with_cleanup,
)
from perno_web.compression import (
    Adler32,
    BrotliDecoder,
    BrotliEncoder,
    CompressionConfig,
    CompressionService,
    ContentEncoding,
    Crc32,
    DecompressionLimits,
    DecompressionService,
    DeflateDecoder,
    DeflateEncoder,
    GzipDecoder,
    GzipEncoder,
    NoCompression,
    StreamDecoder,
    StreamEncoder,
    ZlibDecoder,
    ZlibEncoder,
    ZstdDecoder,
    ZstdEncoder,
    adler32,
    adler32_update,
    crc32,
    crc32_update,
    has_no_transform,
    negotiate_content_encoding,
)
from perno_web.cookies import (
    validate_cookie_domain,
    validate_cookie_name,
    validate_cookie_path,
    validate_cookie_value,
)
from perno_web.extract import (
    PathParamSlot,
    PathParams,
    QueryParams,
    ShardStreamTracker,
    WebIo,
    WebUpgradeDropFn,
    WebUpgradePayload,
    WebUpgradeRunFn,
    WebUpgradeSlot,
    check_content_length_and_collect,
    parse_decimal_int,
    percent_decode_span,
    validate_utf8,
)
from perno_web.form_multipart import (
    FORM_DEFAULT_MAX_BYTES,
    FORM_DEFAULT_MAX_FIELDS,
    MULTIPART_DEFAULT_MAX_BYTES,
    MULTIPART_DEFAULT_MAX_DISK_BYTES,
    MULTIPART_DEFAULT_MAX_FIELD_BYTES,
    MULTIPART_DEFAULT_MAX_OPEN_SPOOL_FILES,
    MULTIPART_DEFAULT_MAX_PARTS,
    MULTIPART_DEFAULT_MAX_PART_HEADERS,
    MULTIPART_DEFAULT_MAX_PART_HEADER_BYTES,
    FormField,
    FormParams,
    MultipartConfig,
    MultipartEvent,
    MultipartField,
    MultipartPartMeta,
    MultipartParser,
    PartHeader,
    SpoolFile,
    is_form_content_type,
    parse_multipart_boundary,
    validate_multipart_boundary,
)
from perno_web.json import (
    JSON_DEFAULT_MAX_BYTES,
    JSON_DEFAULT_MAX_DEPTH,
    JsonCodec,
    JsonReader,
    JsonWriter,
    is_json_content_type,
    read_json_value,
    write_json_value,
)
from perno_web.metrics import (
    MetricsRegistry,
    MetricsService,
    WebRuntimeStats,
)
from perno_web.middleware import (
    BodyLimitService,
    CorsService,
    LayeredMakeService,
    RequestIdService,
    SecurityHeadersService,
    StackLayer,
    TimeoutService,
    TraceLayer,
    TraceOnRequestFn,
    TraceOnResponseFn,
    TraceService,
)
from perno_web.response import (
    BodyLimitAware,
    PooledIntoResponse,
    WebLimitsConfig,
    WithStatus,
    bytes_response,
    empty_response,
    text_response,
    to_http_response,
    to_http_response_pooled,
    with_status,
)
from perno_web.router import (
    AppMakeService,
    RadixTree,
    RouteMatch,
    RouteRecord,
    RouterService,
)
from perno_web.scratch import (
    REQUEST_ID_HEX_LEN,
    LocalRc,
    ResponseScratchPool,
    format_hex_u64,
    format_request_id_inline,
)
from perno_web.security import (
    CsrfService,
    RateLimitService,
    TrustedProxyService,
    resolve_client_ip,
)
from perno_web.server import (
    TlsReloadHandle,
    TlsReloadStats,
    WebUpgradeHandler,
    serve_listener,
    serve_on_runtime,
    serve_tls_listener,
    serve_tls_on_runtime,
)
from perno_web.session import SessionService
from perno_web.static_files import MimeType, PathSecurity
from perno_web.stream import (
    NDJSON_DEFAULT_MAX_ITEMS,
    NDJSON_DEFAULT_MAX_LINE_BYTES,
    NDJSON_DEFAULT_MAX_TOTAL_BYTES,
    NdjsonLineReader,
    is_ndjson_content_type,
)
from perno_web.testing import TestClient, TestResponse
from perno_web.ws import (
    WS_GUID,
    WS_OPCODE_BINARY,
    WS_OPCODE_CLOSE,
    WS_OPCODE_CONTINUATION,
    WS_OPCODE_PING,
    WS_OPCODE_PONG,
    WS_OPCODE_TEXT,
    NegotiatedPerMessageDeflate,
    PerMessageDeflateConfig,
    WsCodecError,
    WsFrameCodec,
    WsHeartbeat,
    WsHeartbeatConfig,
    WsReadHalf,
    WsServerHandshake,
    WsWriteHalf,
    base64_decode,
    base64_encode,
    compute_ws_accept,
    sha1,
    validate_h1_ws_upgrade,
    validate_h2_ws_connect,
)
