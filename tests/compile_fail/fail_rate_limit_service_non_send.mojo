"""Compile-fail guard: `RateLimitService` holds shard-local `!Send` state and MUST NOT satisfy `Send`."""

from perno.spi import Send
from perno_web import App
from perno_web.router import RouterService
from perno_web.security import RateLimitLayer, RateLimitService


def _require_send[T: Send](var x: T):
    _ = x^


def main() raises:
    var app = App()
    var svc = RateLimitLayer().layer(app^.into_service())
    _require_send(svc^)
