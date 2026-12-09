from perno_http import Extensions, Request
from perno_web import ShardState
from perno_web.extract import RequestParts


struct _LocalOnly(Deinitable, Movable):
    var x: Int

    def __init__(out self, x: Int):
        self.x = x


def _check(var st: ShardState[_LocalOnly]):
    var ext = Extensions()
    _ = ext.insert(st^)


def main() raises:
    var parts, _ = RequestParts.from_request(Request.get("/"))
    var st = ShardState[_LocalOnly].from_request_parts(parts)
    _check(st^)
