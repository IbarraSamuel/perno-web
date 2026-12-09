"""Tier-3 Experimental (`perno_web.experimental`) — Runtime Stats & Route Catalog Previews."""

from std.collections import List

from perno.core.traits import Send
from perno_web.router import App, MethodFilter, RouteRecord, Router


struct WebRuntimeStats(Copyable, Defaultable, Movable, Writable):
    """Opt-in shard-local web diagnostic counters (zero global overhead)."""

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
            ")",
        )


@fieldwise_init
struct OpenApiRouteEntry(Copyable, Deinitable, Movable, Send, Writable):
    """Metadata view over a single registered `RouteRecord` (introspection only).
    """

    var id: Int
    var methods: String
    var method_mask: UInt16
    var pattern: String
    var summary: StaticString
    var description: StaticString
    var tag: StaticString
    var deprecated: Bool
    var request_type: StaticString
    var response_type: StaticString
    var param_names: List[String]

    def __init__(out self, *, copy: Self):
        self.id = copy.id
        self.methods = copy.methods
        self.method_mask = copy.method_mask
        self.pattern = copy.pattern
        self.summary = copy.summary
        self.description = copy.description
        self.tag = copy.tag
        self.deprecated = copy.deprecated
        self.request_type = copy.request_type
        self.response_type = copy.response_type
        self.param_names = copy.param_names.copy()

    @staticmethod
    def from_record(rec: RouteRecord) -> Self:
        return Self(
            id=rec.id,
            methods=MethodFilter.format_allow_header(rec.method_mask),
            method_mask=rec.method_mask,
            pattern=rec.pattern,
            summary=rec.meta.summary,
            description=rec.meta.description,
            tag=rec.meta.tag,
            deprecated=rec.meta.deprecated,
            request_type=rec.meta.request_type,
            response_type=rec.meta.response_type,
            param_names=rec.param_names.copy(),
        )

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.methods, " ", self.pattern)
        if self.tag.byte_length() > 0:
            writer.write(" [", self.tag, "]")
        if self.summary.byte_length() > 0:
            writer.write(" - ", self.summary)
        if self.deprecated:
            writer.write(" (deprecated)")


struct OpenApiRouteCatalog(
    Copyable, Defaultable, Deinitable, Movable, Send, Sized, Writable
):
    """Introspectable catalog over `Router.route_records()` / `App.route_records()`.

    Collects route metadata (`RouteMeta` + `param_names` + `method_mask`) for
    diagnostics and v0.2 OpenAPI layering without generating OpenAPI schemas.
    """

    var entries: List[OpenApiRouteEntry]

    def __init__(out self):
        self.entries = List[OpenApiRouteEntry]()

    def __init__(out self, *, copy: Self):
        self.entries = copy.entries.copy()

    @staticmethod
    def from_records(records: List[RouteRecord]) -> Self:
        var cat = Self()
        for i in range(len(records)):
            cat.entries.append(OpenApiRouteEntry.from_record(records[i]))
        return cat^

    @staticmethod
    def from_router(router: Router) -> Self:
        return Self.from_records(router.route_records())

    @staticmethod
    def from_app(app: App) -> Self:
        return Self.from_records(app.route_records())

    def __len__(self) -> Int:
        return len(self.entries)

    def find_by_tag(self, tag: StringSpan) -> List[OpenApiRouteEntry]:
        var out = List[OpenApiRouteEntry]()
        var tag_bytes = tag.as_bytes()
        for i in range(len(self.entries)):
            if self.entries[i].tag.as_bytes() == tag_bytes:
                out.append(self.entries[i].copy())
        return out^

    def find_by_pattern(self, pattern: StringSpan) -> List[OpenApiRouteEntry]:
        var out = List[OpenApiRouteEntry]()
        var pat_bytes = pattern.as_bytes()
        for i in range(len(self.entries)):
            if self.entries[i].pattern.as_bytes() == pat_bytes:
                out.append(self.entries[i].copy())
        return out^

    def write_to(self, mut writer: Some[Writer]):
        writer.write("OpenApiRouteCatalog(", len(self.entries), " routes)")
        for i in range(len(self.entries)):
            writer.write("\n  ", self.entries[i])
