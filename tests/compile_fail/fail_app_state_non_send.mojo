from perno_web import App


struct _NotSendState(Copyable, Deinitable, Movable):
    var count: Int

    def __init__(out self, count: Int):
        self.count = count


def main():
    var app = App()
    app.with_state(_NotSendState(1))
