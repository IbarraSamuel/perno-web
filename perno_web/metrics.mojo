"""Multi-shard TSan-clean runtime telemetry (`WebRuntimeStats`, `MetricsRegistry`, `MetricsLayer`, Prometheus `/metrics`).

Uses `@align(128)` cache-line-padded per-shard slots indexed by `io.io_shard_id()`
with relaxed `Atomic[UInt64]` scalar counters and per-shard synchronized
`perno.introspect.HdrLatencyHistogram` (`sum_ns` / `count_le_ns`) so request
hot paths run at `alloc_spy == 0` with zero cross-shard false sharing and
100% TSan-clean all-shard Prometheus scrapes.
"""

from std.atomic import Atomic, Ordering
from std.builtin.rebind import downcast, rebind_var
from std.collections import Array, List, Span
from std.memory import (
    Allocation,
    Layout,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from perno import StopToken
from perno.bytes import Bytes, BytesMut
from perno.introspect import HdrLatencyHistogram
from perno.service import Layer, Service
from perno.spi import Io, Send, Sync, cpu_relax as _cpu_relax
from perno_tls import TlsAcceptor
from perno_http import (
    Body,
    HeaderId,
    HeaderMap,
    HttpError,
    Method,
    Request,
    Response,
    StatusCode,
)
from perno_web.response import BodyLimitAware


comptime METRICS_MAX_SHARDS: Int = 64


# ===-----------------------------------------------------------------------===#
# WebRuntimeStats (Aggregated Snapshot + v0.1 Compatible Direct Counter Struct)
# ===-----------------------------------------------------------------------===#


struct WebRuntimeStats(Copyable, Defaultable, Movable, Send, Sync, Writable):
    """Aggregated web runtime diagnostic counters (v0.1 compatible + v0.2 extensions).
    """

    var requests_total: UInt64
    var routes_matched: UInt64
    var not_found_count: UInt64
    var method_not_allowed_count: UInt64
    var rejections_count: UInt64
    var ws_upgrades: UInt64
    var sse_streams_opened: UInt64
    var static_files_served: UInt64
    var responses_compressed: UInt64
    var decompression_bombs_blocked: UInt64
    var rate_limited_count: UInt64
    var tls_handshakes_total: UInt64
    var tls_handshakes_resumed: UInt64
    var status_2xx: UInt64
    var status_3xx: UInt64
    var status_4xx: UInt64
    var status_5xx: UInt64
    var latency_count: UInt64
    var latency_sum_ns: UInt64

    @inline(.always)
    def __init__(out self):
        self.requests_total = 0
        self.routes_matched = 0
        self.not_found_count = 0
        self.method_not_allowed_count = 0
        self.rejections_count = 0
        self.ws_upgrades = 0
        self.sse_streams_opened = 0
        self.static_files_served = 0
        self.responses_compressed = 0
        self.decompression_bombs_blocked = 0
        self.rate_limited_count = 0
        self.tls_handshakes_total = 0
        self.tls_handshakes_resumed = 0
        self.status_2xx = 0
        self.status_3xx = 0
        self.status_4xx = 0
        self.status_5xx = 0
        self.latency_count = 0
        self.latency_sum_ns = 0

    @inline(.always)
    def reset(mut self):
        self.requests_total = 0
        self.routes_matched = 0
        self.not_found_count = 0
        self.method_not_allowed_count = 0
        self.rejections_count = 0
        self.ws_upgrades = 0
        self.sse_streams_opened = 0
        self.static_files_served = 0
        self.responses_compressed = 0
        self.decompression_bombs_blocked = 0
        self.rate_limited_count = 0
        self.tls_handshakes_total = 0
        self.tls_handshakes_resumed = 0
        self.status_2xx = 0
        self.status_3xx = 0
        self.status_4xx = 0
        self.status_5xx = 0
        self.latency_count = 0
        self.latency_sum_ns = 0

    @inline(.always)
    def record_match(mut self):
        self.requests_total += 1
        self.routes_matched += 1

    @inline(.always)
    def record_not_found(mut self):
        self.requests_total += 1
        self.not_found_count += 1

    @inline(.always)
    def record_method_not_allowed(mut self):
        self.requests_total += 1
        self.method_not_allowed_count += 1

    @inline(.always)
    def record_rejection(mut self):
        self.rejections_count += 1

    @inline(.always)
    def record_ws_upgrade(mut self):
        self.ws_upgrades += 1

    @inline(.always)
    def record_sse_open(mut self):
        self.sse_streams_opened += 1

    @inline(.always)
    def record_static_file(mut self):
        self.static_files_served += 1

    @inline(.always)
    def record_compressed(mut self):
        self.responses_compressed += 1

    @inline(.always)
    def record_bomb_blocked(mut self):
        self.decompression_bombs_blocked += 1

    @inline(.always)
    def record_rate_limited(mut self):
        self.rate_limited_count += 1

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            "WebRuntimeStats(requests=",
            self.requests_total,
            ", matched=",
            self.routes_matched,
            ", 404=",
            self.not_found_count,
            ", 405=",
            self.method_not_allowed_count,
            ", rejections=",
            self.rejections_count,
            ", ws=",
            self.ws_upgrades,
            ", sse=",
            self.sse_streams_opened,
            ", static=",
            self.static_files_served,
            ", compressed=",
            self.responses_compressed,
            ", bombs_blocked=",
            self.decompression_bombs_blocked,
            ", rate_limited=",
            self.rate_limited_count,
            ")",
        )


# ===-----------------------------------------------------------------------===#
# @align(128) Per-Shard Metrics Slot (Zero False Sharing, TSan-Clean)
# ===-----------------------------------------------------------------------===#


@align(128)
struct _ShardMetricsSlot(Defaultable, Deinitable, not Movable):
    """Cache-line-padded per-shard metrics slot (single-writer relaxed atomics + guarded HdrLatencyHistogram).
    """

    var requests_total: Atomic[UInt64]
    var routes_matched: Atomic[UInt64]
    var not_found_count: Atomic[UInt64]
    var method_not_allowed_count: Atomic[UInt64]
    var rejections_count: Atomic[UInt64]
    var ws_upgrades: Atomic[UInt64]
    var sse_streams_opened: Atomic[UInt64]
    var static_files_served: Atomic[UInt64]
    var responses_compressed: Atomic[UInt64]
    var decompression_bombs_blocked: Atomic[UInt64]
    var rate_limited_count: Atomic[UInt64]
    var tls_handshakes_total: Atomic[UInt64]
    var tls_handshakes_resumed: Atomic[UInt64]
    var status_2xx: Atomic[UInt64]
    var status_3xx: Atomic[UInt64]
    var status_4xx: Atomic[UInt64]
    var status_5xx: Atomic[UInt64]
    var hist_lock: Atomic[UInt8]
    var latency_hist: HdrLatencyHistogram

    def __init__(out self):
        self.requests_total = Atomic[UInt64](0)
        self.routes_matched = Atomic[UInt64](0)
        self.not_found_count = Atomic[UInt64](0)
        self.method_not_allowed_count = Atomic[UInt64](0)
        self.rejections_count = Atomic[UInt64](0)
        self.ws_upgrades = Atomic[UInt64](0)
        self.sse_streams_opened = Atomic[UInt64](0)
        self.static_files_served = Atomic[UInt64](0)
        self.responses_compressed = Atomic[UInt64](0)
        self.decompression_bombs_blocked = Atomic[UInt64](0)
        self.rate_limited_count = Atomic[UInt64](0)
        self.tls_handshakes_total = Atomic[UInt64](0)
        self.tls_handshakes_resumed = Atomic[UInt64](0)
        self.status_2xx = Atomic[UInt64](0)
        self.status_3xx = Atomic[UInt64](0)
        self.status_4xx = Atomic[UInt64](0)
        self.status_5xx = Atomic[UInt64](0)
        self.hist_lock = Atomic[UInt8](0)
        self.latency_hist = HdrLatencyHistogram()

    @inline(.always)
    def lock_hist(mut self):
        while True:
            var expected: UInt8 = 0
            if self.hist_lock.compare_exchange[
                success_ordering=Ordering.acquire,
                failure_ordering=Ordering.relaxed,
            ](expected, UInt8(1)):
                return
            _cpu_relax()

    @inline(.always)
    def unlock_hist(mut self):
        self.hist_lock.store[ordering=Ordering.release](UInt8(0))

    @inline(.always)
    def record_latency_ns(mut self, latency_ns: UInt64):
        self.lock_hist()
        self.latency_hist.record_ns(latency_ns)
        self.unlock_hist()


struct _MetricsStore(Defaultable, Deinitable, not Movable):
    var refcount: Atomic[Int]
    var num_shards: Int
    var slots: MutPointer[_ShardMetricsSlot, MutUnsafeUntrackedOrigin]
    var tls_acceptor: Optional[TlsAcceptor]

    def __init__(out self):
        self.refcount = Atomic[Int](1)
        self.num_shards = METRICS_MAX_SHARDS
        var a = alloc(Layout[_ShardMetricsSlot](length=METRICS_MAX_SHARDS))
        var p = a^.unsafe_leak()
        for i in range(METRICS_MAX_SHARDS):

            def _mk() -> _ShardMetricsSlot:
                return _ShardMetricsSlot()

            p.unsafe_offset(i).unsafe_write(init_with=_mk)
        self.slots = p
        self.tls_acceptor = None

    def __deinit__(deinit self):
        for i in range(self.num_shards):
            self.slots.unsafe_offset(i).unsafe_deinit_pointee()
        dealloc(
            Allocation[_ShardMetricsSlot](
                unsafe_owned_ptr=self.slots,
                layout=Layout[_ShardMetricsSlot](length=self.num_shards),
            )
        )


# Prometheus standard web-tier latency histogram buckets (nanoseconds & labels).
comptime _PROM_BUCKET_COUNT: Int = 14
comptime _PROM_BUCKETS_NS: Array[UInt64, _PROM_BUCKET_COUNT] = [
    UInt64(500_000),  # 0.0005s (500us)
    UInt64(1_000_000),  # 0.001s  (1ms)
    UInt64(2_500_000),  # 0.0025s (2.5ms)
    UInt64(5_000_000),  # 0.005s  (5ms)
    UInt64(10_000_000),  # 0.01s   (10ms)
    UInt64(25_000_000),  # 0.025s  (25ms)
    UInt64(50_000_000),  # 0.05s   (50ms)
    UInt64(100_000_000),  # 0.1s    (100ms)
    UInt64(250_000_000),  # 0.25s   (250ms)
    UInt64(500_000_000),  # 0.5s    (500ms)
    UInt64(1_000_000_000),  # 1.0s
    UInt64(2_500_000_000),  # 2.5s
    UInt64(5_000_000_000),  # 5.0s
    UInt64(10_000_000_000),  # 10.0s
]
comptime _PROM_BUCKET_LABELS: Array[StaticString, _PROM_BUCKET_COUNT] = [
    "0.0005",
    "0.001",
    "0.0025",
    "0.005",
    "0.01",
    "0.025",
    "0.05",
    "0.1",
    "0.25",
    "0.5",
    "1",
    "2.5",
    "5",
    "10",
]


def _append_u64(mut out: BytesMut, val: UInt64):
    if val == 0:
        out.push(UInt8(ord("0")))
        return
    var digits = Array[UInt8, 24](fill=UInt8(0))
    var n = 0
    var v = val
    while v > 0:
        digits[n] = UInt8(ord("0") + Int(v % UInt64(10)))
        v //= UInt64(10)
        n += 1
    var i = n - 1
    while i >= 0:
        out.push(digits[i])
        i -= 1


def _append_ns_as_seconds(mut out: BytesMut, ns: UInt64):
    var secs = ns // UInt64(1_000_000_000)
    var rem = ns % UInt64(1_000_000_000)
    _append_u64(out, secs)
    out.push(UInt8(ord(".")))
    var div = UInt64(100_000_000)
    for _ in range(9):
        out.push(UInt8(ord("0") + Int((rem // div) % UInt64(10))))
        div //= UInt64(10)


def _append_counter_line(
    mut out: BytesMut, name: StaticString, help: StaticString, val: UInt64
):
    out.extend("# HELP ".as_bytes())
    out.extend(name.as_bytes())
    out.push(UInt8(ord(" ")))
    out.extend(help.as_bytes())
    out.extend("\n# TYPE ".as_bytes())
    out.extend(name.as_bytes())
    out.extend(" counter\n".as_bytes())
    out.extend(name.as_bytes())
    out.push(UInt8(ord(" ")))
    _append_u64(out, val)
    out.push(UInt8(ord("\n")))


# ===-----------------------------------------------------------------------===#
# MetricsRegistry (Send + Sync All-Shard Telemetry Handle)
# ===-----------------------------------------------------------------------===#


struct MetricsRegistry(Copyable, Defaultable, Deinitable, Movable, Send, Sync):
    """Shared all-shard metrics registry (`@align(128)` per-shard slots, `alloc_spy == 0` hot path).
    """

    var _ptr: MutPointer[_MetricsStore, MutUnsafeUntrackedOrigin]

    def __init__(out self):
        var a = alloc(Layout[_MetricsStore].single())
        var p = a^.unsafe_leak()

        def _mk() -> _MetricsStore:
            return _MetricsStore()

        p.unsafe_write(init_with=_mk)
        self._ptr = p

    @inline(.always)
    def __init__(out self, *, copy: Self):
        _ = copy._ptr[].refcount.fetch_add[ordering=Ordering.relaxed](1)
        self._ptr = copy._ptr

    @inline(.always)
    def __init__(out self, *, deinit move: Self):
        self._ptr = move._ptr

    def __deinit__(deinit self):
        var prev = self._ptr[].refcount.fetch_sub[ordering=Ordering.release](1)
        if prev == 1:
            _ = self._ptr[].refcount.load[ordering=Ordering.acquire]()
            self._ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[_MetricsStore](
                    unsafe_owned_ptr=self._ptr,
                    layout=Layout[_MetricsStore].single(),
                )
            )

    def with_tls_acceptor(self, acceptor: TlsAcceptor) -> Self:
        """Attaches a `TlsAcceptor` to expose cold-path reload & ticket-rotation counters.
        """
        self._ptr[].tls_acceptor = Optional(acceptor.copy())
        return self.copy()

    @inline(.always)
    def _slot(
        self, shard_id: Int
    ) -> MutPointer[_ShardMetricsSlot, MutUnsafeUntrackedOrigin]:
        var idx = shard_id & (METRICS_MAX_SHARDS - 1)
        return self._ptr[].slots.unsafe_offset(idx)

    @inline(.always)
    def record_match(self, shard_id: Int):
        var s = self._slot(shard_id)
        _ = s[].requests_total.fetch_add[ordering=Ordering.relaxed](1)
        _ = s[].routes_matched.fetch_add[ordering=Ordering.relaxed](1)

    @inline(.always)
    def record_not_found(self, shard_id: Int):
        var s = self._slot(shard_id)
        _ = s[].requests_total.fetch_add[ordering=Ordering.relaxed](1)
        _ = s[].not_found_count.fetch_add[ordering=Ordering.relaxed](1)

    @inline(.always)
    def record_method_not_allowed(self, shard_id: Int):
        var s = self._slot(shard_id)
        _ = s[].requests_total.fetch_add[ordering=Ordering.relaxed](1)
        _ = s[].method_not_allowed_count.fetch_add[ordering=Ordering.relaxed](1)

    @inline(.always)
    def record_rejection(self, shard_id: Int):
        _ = self._slot(shard_id)[].rejections_count.fetch_add[
            ordering=Ordering.relaxed
        ](1)

    @inline(.always)
    def record_ws_upgrade(self, shard_id: Int):
        _ = self._slot(shard_id)[].ws_upgrades.fetch_add[
            ordering=Ordering.relaxed
        ](1)

    @inline(.always)
    def record_sse_open(self, shard_id: Int):
        _ = self._slot(shard_id)[].sse_streams_opened.fetch_add[
            ordering=Ordering.relaxed
        ](1)

    @inline(.always)
    def record_static_file(self, shard_id: Int):
        _ = self._slot(shard_id)[].static_files_served.fetch_add[
            ordering=Ordering.relaxed
        ](1)

    @inline(.always)
    def record_compressed(self, shard_id: Int):
        _ = self._slot(shard_id)[].responses_compressed.fetch_add[
            ordering=Ordering.relaxed
        ](1)

    @inline(.always)
    def record_bomb_blocked(self, shard_id: Int):
        _ = self._slot(shard_id)[].decompression_bombs_blocked.fetch_add[
            ordering=Ordering.relaxed
        ](1)

    @inline(.always)
    def record_rate_limited(self, shard_id: Int):
        _ = self._slot(shard_id)[].rate_limited_count.fetch_add[
            ordering=Ordering.relaxed
        ](1)

    @inline(.always)
    def record_tls_handshake(self, shard_id: Int, resumed: Bool):
        var s = self._slot(shard_id)
        _ = s[].tls_handshakes_total.fetch_add[ordering=Ordering.relaxed](1)
        if resumed:
            _ = s[].tls_handshakes_resumed.fetch_add[ordering=Ordering.relaxed](
                1
            )

    @inline(.always)
    def record_response(
        self, shard_id: Int, status: StatusCode, latency_ns: UInt64
    ):
        var s = self._slot(shard_id)
        var code = status.as_u16()
        if code >= 200 and code < 300:
            _ = s[].status_2xx.fetch_add[ordering=Ordering.relaxed](1)
        elif code >= 300 and code < 400:
            _ = s[].status_3xx.fetch_add[ordering=Ordering.relaxed](1)
        elif code >= 400 and code < 500:
            _ = s[].status_4xx.fetch_add[ordering=Ordering.relaxed](1)
        elif code >= 500:
            _ = s[].status_5xx.fetch_add[ordering=Ordering.relaxed](1)
        s[].record_latency_ns(latency_ns)

    def snapshot(self) -> WebRuntimeStats:
        """Aggregates counters and latency totals cleanly across all shards (TSan-clean).
        """
        var agg = WebRuntimeStats()
        for i in range(self._ptr[].num_shards):
            var s = self._ptr[].slots.unsafe_offset(i)
            agg.requests_total += s[].requests_total.load[
                ordering=Ordering.relaxed
            ]()
            agg.routes_matched += s[].routes_matched.load[
                ordering=Ordering.relaxed
            ]()
            agg.not_found_count += s[].not_found_count.load[
                ordering=Ordering.relaxed
            ]()
            agg.method_not_allowed_count += s[].method_not_allowed_count.load[
                ordering=Ordering.relaxed
            ]()
            agg.rejections_count += s[].rejections_count.load[
                ordering=Ordering.relaxed
            ]()
            agg.ws_upgrades += s[].ws_upgrades.load[ordering=Ordering.relaxed]()
            agg.sse_streams_opened += s[].sse_streams_opened.load[
                ordering=Ordering.relaxed
            ]()
            agg.static_files_served += s[].static_files_served.load[
                ordering=Ordering.relaxed
            ]()
            agg.responses_compressed += s[].responses_compressed.load[
                ordering=Ordering.relaxed
            ]()
            agg.decompression_bombs_blocked += (
                s[].decompression_bombs_blocked.load[
                    ordering=Ordering.relaxed
                ]()
            )
            agg.rate_limited_count += s[].rate_limited_count.load[
                ordering=Ordering.relaxed
            ]()
            agg.tls_handshakes_total += s[].tls_handshakes_total.load[
                ordering=Ordering.relaxed
            ]()
            agg.tls_handshakes_resumed += s[].tls_handshakes_resumed.load[
                ordering=Ordering.relaxed
            ]()
            agg.status_2xx += s[].status_2xx.load[ordering=Ordering.relaxed]()
            agg.status_3xx += s[].status_3xx.load[ordering=Ordering.relaxed]()
            agg.status_4xx += s[].status_4xx.load[ordering=Ordering.relaxed]()
            agg.status_5xx += s[].status_5xx.load[ordering=Ordering.relaxed]()
            s[].lock_hist()
            agg.latency_count += s[].latency_hist.count()
            agg.latency_sum_ns += s[].latency_hist.sum_ns()
            s[].unlock_hist()
        return agg^

    def render_prometheus(self) -> Bytes:
        """Renders all-shard metrics & `HdrLatencyHistogram` buckets in Prometheus text exposition format.
        """
        var agg = WebRuntimeStats()
        var bucket_counts = Array[UInt64, _PROM_BUCKET_COUNT](fill=UInt64(0))
        var buckets_ns = materialize[_PROM_BUCKETS_NS]()

        for i in range(self._ptr[].num_shards):
            var s = self._ptr[].slots.unsafe_offset(i)
            agg.requests_total += s[].requests_total.load[
                ordering=Ordering.relaxed
            ]()
            agg.routes_matched += s[].routes_matched.load[
                ordering=Ordering.relaxed
            ]()
            agg.not_found_count += s[].not_found_count.load[
                ordering=Ordering.relaxed
            ]()
            agg.method_not_allowed_count += s[].method_not_allowed_count.load[
                ordering=Ordering.relaxed
            ]()
            agg.rejections_count += s[].rejections_count.load[
                ordering=Ordering.relaxed
            ]()
            agg.ws_upgrades += s[].ws_upgrades.load[ordering=Ordering.relaxed]()
            agg.sse_streams_opened += s[].sse_streams_opened.load[
                ordering=Ordering.relaxed
            ]()
            agg.static_files_served += s[].static_files_served.load[
                ordering=Ordering.relaxed
            ]()
            agg.responses_compressed += s[].responses_compressed.load[
                ordering=Ordering.relaxed
            ]()
            agg.decompression_bombs_blocked += (
                s[].decompression_bombs_blocked.load[
                    ordering=Ordering.relaxed
                ]()
            )
            agg.rate_limited_count += s[].rate_limited_count.load[
                ordering=Ordering.relaxed
            ]()
            agg.tls_handshakes_total += s[].tls_handshakes_total.load[
                ordering=Ordering.relaxed
            ]()
            agg.tls_handshakes_resumed += s[].tls_handshakes_resumed.load[
                ordering=Ordering.relaxed
            ]()
            agg.status_2xx += s[].status_2xx.load[ordering=Ordering.relaxed]()
            agg.status_3xx += s[].status_3xx.load[ordering=Ordering.relaxed]()
            agg.status_4xx += s[].status_4xx.load[ordering=Ordering.relaxed]()
            agg.status_5xx += s[].status_5xx.load[ordering=Ordering.relaxed]()
            s[].lock_hist()
            agg.latency_count += s[].latency_hist.count()
            agg.latency_sum_ns += s[].latency_hist.sum_ns()
            for b in range(_PROM_BUCKET_COUNT):
                bucket_counts[b] += s[].latency_hist.count_le_ns(buckets_ns[b])
            s[].unlock_hist()

        var out = BytesMut(capacity=2048)
        _append_counter_line(
            out,
            "perno_web_requests_total",
            "Total HTTP requests routed.",
            agg.requests_total,
        )
        _append_counter_line(
            out,
            "perno_web_routes_matched_total",
            "Total HTTP requests matching a route.",
            agg.routes_matched,
        )
        _append_counter_line(
            out,
            "perno_web_not_found_total",
            "Total HTTP 404 responses.",
            agg.not_found_count,
        )
        _append_counter_line(
            out,
            "perno_web_method_not_allowed_total",
            "Total HTTP 405 responses.",
            agg.method_not_allowed_count,
        )
        _append_counter_line(
            out,
            "perno_web_rejections_total",
            "Total extractor/middleware rejections.",
            agg.rejections_count,
        )
        _append_counter_line(
            out,
            "perno_web_ws_upgrades_total",
            "Total WebSocket upgrades (H1 101 + RFC 8441 H2 200).",
            agg.ws_upgrades,
        )
        _append_counter_line(
            out,
            "perno_web_sse_streams_opened_total",
            "Total SSE streams opened.",
            agg.sse_streams_opened,
        )
        _append_counter_line(
            out,
            "perno_web_static_files_served_total",
            "Total static files served.",
            agg.static_files_served,
        )
        _append_counter_line(
            out,
            "perno_web_responses_compressed_total",
            "Total HTTP responses compressed.",
            agg.responses_compressed,
        )
        _append_counter_line(
            out,
            "perno_web_decompression_bombs_blocked_total",
            "Total decompression bombs blocked.",
            agg.decompression_bombs_blocked,
        )
        _append_counter_line(
            out,
            "perno_web_rate_limited_total",
            "Total HTTP 429 rate-limited requests.",
            agg.rate_limited_count,
        )
        _append_counter_line(
            out,
            "perno_web_tls_handshakes_total",
            "Total observed TLS requests/handshakes.",
            agg.tls_handshakes_total,
        )
        _append_counter_line(
            out,
            "perno_web_tls_handshakes_resumed_total",
            "Total observed resumed TLS sessions.",
            agg.tls_handshakes_resumed,
        )

        # Status class breakdown
        out.extend(
            "# HELP perno_web_responses_by_status_total HTTP responses by"
            " status class.\n# TYPE perno_web_responses_by_status_total"
            " counter\n".as_bytes()
        )
        out.extend(
            'perno_web_responses_by_status_total{class="2xx"} '.as_bytes()
        )
        _append_u64(out, agg.status_2xx)
        out.extend(
            '\nperno_web_responses_by_status_total{class="3xx"} '.as_bytes()
        )
        _append_u64(out, agg.status_3xx)
        out.extend(
            '\nperno_web_responses_by_status_total{class="4xx"} '.as_bytes()
        )
        _append_u64(out, agg.status_4xx)
        out.extend(
            '\nperno_web_responses_by_status_total{class="5xx"} '.as_bytes()
        )
        _append_u64(out, agg.status_5xx)
        out.push(UInt8(ord("\n")))

        # Optional cold-path TLS acceptor counters
        if case .some(ref acc) = self._ptr[].tls_acceptor:
            _append_counter_line(
                out,
                "perno_web_tls_reloads_total",
                "Total live TLS certificate/config reloads.",
                acc.reload_count(),
            )
            _append_counter_line(
                out,
                "perno_web_tls_ticket_rotations_total",
                "Total live TLS session ticket key rotations.",
                acc.ticket_rotation_count(),
            )

        # Request latency histogram
        out.extend(
            "# HELP perno_web_request_duration_seconds HTTP request latency"
            " histogram.\n# TYPE perno_web_request_duration_seconds histogram\n"
            .as_bytes()
        )
        var labels = materialize[_PROM_BUCKET_LABELS]()
        for b in range(_PROM_BUCKET_COUNT):
            out.extend(
                'perno_web_request_duration_seconds_bucket{le="'.as_bytes()
            )
            out.extend(labels[b].as_bytes())
            out.extend('"} '.as_bytes())
            _append_u64(out, bucket_counts[b])
            out.push(UInt8(ord("\n")))
        out.extend(
            'perno_web_request_duration_seconds_bucket{le="+Inf"} '.as_bytes()
        )
        _append_u64(out, agg.latency_count)
        out.extend("\nperno_web_request_duration_seconds_sum ".as_bytes())
        _append_ns_as_seconds(out, agg.latency_sum_ns)
        out.extend("\nperno_web_request_duration_seconds_count ".as_bytes())
        _append_u64(out, agg.latency_count)
        out.push(UInt8(ord("\n")))

        return out^.freeze()

    def prometheus_response(self) -> Response:
        """Builds a `200 OK` Prometheus text exposition `Response`."""
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("text/plain; version=0.0.4; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.full(self.render_prometheus()),
        )


# ===-----------------------------------------------------------------------===#
# MetricsLayer & MetricsService (`alloc_spy == 0` Request Hot Path)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _call_inner_metrics[
    S: Service
](
    mut inner: S, mut io: Some[Io], var req: Request, tok: StopToken
) raises HttpError -> Response:
    comptime assert S.Request == Request, "MetricsLayer requires Request"
    comptime assert S.Response == Response, "MetricsLayer requires Response"
    comptime assert S.Error == HttpError, "MetricsLayer requires HttpError"
    try:
        var raw = inner.call(io, rebind_var[S.Request](req^), tok)
        return rebind_var[Response](raw^)
    except err:
        raise rebind_var[HttpError](err^)


struct MetricsService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Send where conforms_to(S, Send),
    Service,
):
    """Zero-alloc hot-path metrics recording middleware with optional `/metrics` Prometheus endpoint.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _registry: MetricsRegistry
    var _scrape_path: Optional[StaticString]

    def __init__(
        out self,
        var inner: Self.S,
        registry: MetricsRegistry,
        scrape_path: Optional[StaticString] = None,
    ):
        self._inner = inner^
        self._registry = registry.copy()
        self._scrape_path = scrape_path

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._registry = copy._registry.copy()
        self._scrape_path = copy._scrape_path

    def _run[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        if case .some(spath) = self._scrape_path:
            if (
                req.method == Method.GET
                and req.uri.path_span() == spath.as_bytes()
            ):
                req.take_body().abort()
                return self._registry.prometheus_response()

        var shard_id = io.io_shard_id()
        var start_ns = io.io_now_ns()

        # Track external TLS session resumption if present on connection_info.
        if case .some(ref ci) = req.connection_info:
            if case .some(ref tls_info) = ci.tls():
                self._registry.record_tls_handshake(shard_id, tls_info.resumed)

        var resp: Response
        if body_limit >= 0:
            comptime if conforms_to(Self.S, BodyLimitAware):
                resp = (
                    Pointer(to=self._inner)
                    .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                    .call_with_body_limit(io, req^, tok, body_limit)
                )
            else:
                resp = _call_inner_metrics(self._inner, io, req^, tok)
        else:
            resp = _call_inner_metrics(self._inner, io, req^, tok)

        var end_ns = io.io_now_ns()
        var dur_ns = (end_ns - start_ns) if end_ns >= start_ns else UInt64(0)
        self._registry.record_response(shard_id, resp.status, dur_ns)
        return resp^

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        return self._run(io, req^, tok, -1)

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        return self._run(io, req^, tok, body_limit)

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        self._inner.on_shard_shutdown(io)


struct MetricsLayer(Copyable, Deinitable, Layer, Movable, Send, Sync):
    """Middleware `Layer` recording request latency & status metrics into `MetricsRegistry`.
    """

    comptime Wrapped[S: Service] = MetricsService[S]

    var registry: MetricsRegistry
    var scrape_path: Optional[StaticString]

    def __init__(
        out self,
        registry: MetricsRegistry,
        scrape_path: Optional[StaticString] = Optional[StaticString](
            "/metrics"
        ),
    ):
        self.registry = registry.copy()
        self.scrape_path = scrape_path

    def __init__(out self, *, copy: Self):
        self.registry = copy.registry.copy()
        self.scrape_path = copy.scrape_path

    def layer[S: Service](deinit self, var inner: S) -> MetricsService[S]:
        return MetricsService[S](inner^, self.registry, self.scrape_path)
