"""Tier-3 Experimental (`perno_web.experimental`) — Runtime Stats & Route Catalog Previews.

`WebRuntimeStats` is promoted to `perno_web.metrics` in v0.2.0 and re-exported
here for v0.1 source compatibility.
"""

from std.collections import List

from perno.spi import Send
from perno_web.metrics import WebRuntimeStats
from perno_web.router import App, MethodFilter, RouteRecord, Router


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
