"""Compile-fail fixture: `!Send` capturing closure must be rejected by `App.with_shard_state`."""

from perno_web.router import App
from perno_web.scratch import LocalRc


struct _ShardCounter(Deinitable, Movable):
    var n: Int

    def __init__(out self, n: Int):
        self.n = n


def main() raises:
    var app = App()
    var local_rc = LocalRc(7)

    def _bad_factory(shard_id: Int) {local_rc} -> _ShardCounter:
        return _ShardCounter(shard_id + local_rc.get())

    # Must fail to compile: capturing a `!Send` LocalRc cannot cross shard threads!
    app.with_shard_state[_ShardCounter](_bad_factory)
