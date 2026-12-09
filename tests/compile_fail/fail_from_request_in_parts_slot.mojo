from perno_web import App, Path, Text


def _bad_order(var body: Text, var id: Path[Int]) -> StaticString:
    _ = body^
    _ = id^
    return "bad"


def main() raises:
    var app = App()
    app.post("/items/{id}", _bad_order)
