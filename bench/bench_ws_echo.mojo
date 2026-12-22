"""RFC 6455 WebSocket throughput & open-loop `HdrLatencyHistogram` client benchmark.

Build with:
  mojo build --Werror -O3 -I . bench/bench_ws_echo.mojo -o /tmp/bench_ws_echo

Modes:
  --mode throughput --host 127.0.0.1 --port PORT [--path /ws] [--conns 32] [--warmup 3] [--secs 10] [--payload-bytes 32]
  --mode open-loop  --host 127.0.0.1 --port PORT [--path /ws] [--conns 16] [--rate 10000] [--secs 5] [--payload-bytes 32]
"""

from std.collections import Array, List, Span
from std.memory import MutPointer, Pointer
from std.sys.arg import argv
from std.time import perf_counter_ns

from perno import Duration, FiberIo, IoGroup, SockAddr, TcpStream, run
from perno.bytes import Bytes, BytesMut
from perno.introspect import HdrLatencyHistogram
from perno.spi import DefaultProactor
from perno_web import WsConfig, WsMessage
from perno_web.spi import WS_OPCODE_TEXT, WsFrameCodec


def _parse_int(s: String, default_val: Int) -> Int:
    try:
        return Int(s)
    except:
        return default_val


def _ws_handshake(
    mut io: FiberIo[DefaultProactor],
    mut tcp: TcpStream,
    host: String,
    port: Int,
    path: String,
    mut codec: WsFrameCodec,
) raises:
    var req = String(
        "GET ",
        path,
        " HTTP/1.1\r\nHost: ",
        host,
        ":",
        port,
        (
            "\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        ),
    )
    _ = tcp.send_all(io, req.as_bytes())

    var hdr_acc = List[UInt8](capacity=512)
    var tmp = List[UInt8](capacity=1024)
    tmp.resize(1024, UInt8(0))
    var hdr_end = -1
    while hdr_end < 0:
        var n = tcp.read(io, Span(tmp))
        if n <= 0:
            raise Error("EOF during WS handshake")
        for i in range(n):
            hdr_acc.append(tmp[i])
        var cur_len = len(hdr_acc)
        if cur_len >= 4:
            for j in range(cur_len - 3):
                if (
                    hdr_acc[j] == 0x0D
                    and hdr_acc[j + 1] == 0x0A
                    and hdr_acc[j + 2] == 0x0D
                    and hdr_acc[j + 3] == 0x0A
                ):
                    hdr_end = j + 4
                    break
        if cur_len > 16384:
            raise Error("WS handshake header too large")

    var head_str = String(
        from_utf8_lossy=Span(hdr_acc).unsafe_subspan(offset=0, length=hdr_end)
    )
    if head_str.find("101") is None:
        raise Error(String("WS handshake failed: ", head_str))

    if len(hdr_acc) > hdr_end:
        codec.feed(
            Span(hdr_acc).unsafe_subspan(
                offset=hdr_end, length=len(hdr_acc) - hdr_end
            )
        )


def _ws_roundtrip(
    mut io: FiberIo[DefaultProactor],
    mut tcp: TcpStream,
    mut codec: WsFrameCodec,
    frame_wire: Span[UInt8, _],
    mut scratch: List[UInt8],
) raises -> Int:
    _ = tcp.send_all(io, frame_wire)
    while True:
        var m_opt = codec.next_message()
        if m_opt:
            var m = m_opt.unsafe_take()
            if m.is_text() or m.is_binary():
                return len(m.data)
            if m.is_close():
                raise Error("unexpected WS close")
        var n = tcp.read(io, Span(scratch))
        if n <= 0:
            raise Error("unexpected EOF reading WS echo")
        codec.feed(Span(scratch).unsafe_subspan(offset=0, length=n))


struct _TpWorkerArg(Deinitable, Movable):
    var host: String
    var port: Int
    var path: String
    var payload: Bytes
    var warmup_end_ns: UInt64
    var meas_end_ns: UInt64
    var ok_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]
    var err_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]
    var bytes_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        host: String,
        port: Int,
        path: String,
        var payload: Bytes,
        warmup_end_ns: UInt64,
        meas_end_ns: UInt64,
        ok_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
        err_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
        bytes_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
    ):
        self.host = host
        self.port = port
        self.path = path
        self.payload = payload^
        self.warmup_end_ns = warmup_end_ns
        self.meas_end_ns = meas_end_ns
        self.ok_ptr = ok_ptr
        self.err_ptr = err_ptr
        self.bytes_ptr = bytes_ptr


def _tp_worker(mut io: FiberIo[DefaultProactor], var arg: _TpWorkerArg) raises:
    var tcp = TcpStream.connect(io, SockAddr.loopback(UInt16(arg.port)))
    with tcp^.closing(io) as s:
        var codec = WsFrameCodec(WsConfig(), is_server=False)
        _ws_handshake(io, s[], arg.host, arg.port, arg.path, codec)

        var mask: Array[UInt8, 4] = [0x11, 0x22, 0x33, 0x44]
        var wire = BytesMut(capacity=16 + len(arg.payload))
        WsFrameCodec.encode_frame(
            wire,
            True,
            WS_OPCODE_TEXT,
            arg.payload.as_span(),
            Optional(mask.copy()),
        )
        var close_wire = BytesMut(capacity=16)
        WsFrameCodec.encode_message(
            close_wire, WsMessage.close(1000, ""), Optional(mask.copy())
        )

        var scratch = List[UInt8](capacity=4096)
        scratch.resize(4096, UInt8(0))
        var okp = arg.ok_ptr
        var errp = arg.err_ptr
        var bp = arg.bytes_ptr

        while True:
            var now = UInt64(perf_counter_ns())
            if now >= arg.meas_end_ns:
                break
            try:
                var got_len = _ws_roundtrip(
                    io, s[], codec, wire.as_span(), scratch
                )
                if now >= arg.warmup_end_ns:
                    okp[] += 1
                    bp[] += got_len
            except:
                if now >= arg.warmup_end_ns:
                    errp[] += 1
                break

        try:
            _ = s[].send_all(io, close_wire.as_span())
        except:
            pass


def _run_throughput(
    host: String,
    port: Int,
    path: String,
    conns: Int,
    warmup_secs: Int,
    secs: Int,
    payload_bytes: Int,
) raises:
    var n_conns = conns if conns >= 1 else 1
    var psize = payload_bytes if payload_bytes >= 1 else 32
    var raw = List[UInt8](capacity=psize)
    for i in range(psize):
        raw.append(UInt8(ord("a") + (i % 26)))
    var payload = Bytes.copy_from(Span(raw))

    def _entry(
        mut io: FiberIo[DefaultProactor],
    ) raises {
        imm host,
        imm port,
        imm path,
        imm payload,
        imm n_conns,
        imm warmup_secs,
        imm secs,
    } -> Bool:
        var ok_counts = List[Int](length=n_conns, fill=0)
        var err_counts = List[Int](length=n_conns, fill=0)
        var byte_counts = List[Int](length=n_conns, fill=0)

        var now = UInt64(perf_counter_ns())
        var warmup_end = now + UInt64(warmup_secs) * UInt64(1_000_000_000)
        var meas_end = warmup_end + UInt64(secs) * UInt64(1_000_000_000)

        var grp = IoGroup.for_io(io)
        for i in range(n_conns):
            var op = Pointer(to=ok_counts[i]).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            var ep = Pointer(to=err_counts[i]).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            var bp = Pointer(to=byte_counts[i]).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            grp.spawn(
                io,
                _TpWorkerArg(
                    host,
                    port,
                    path,
                    payload.copy(),
                    warmup_end,
                    meas_end,
                    op,
                    ep,
                    bp,
                ),
                _tp_worker,
                usable_stack_bytes=256 * 1024,
            )
        grp^.wait_all_raising(io)

        var ok_tot = 0
        var err_tot = 0
        var bytes_tot = 0
        for i in range(n_conns):
            ok_tot += ok_counts[i]
            err_tot += err_counts[i]
            bytes_tot += byte_counts[i]

        var dur_s = Float64(secs if secs >= 1 else 1)
        var rps = Float64(ok_tot) / dur_s
        var mbps = Float64(bytes_tot) / (1024.0 * 1024.0 * dur_s)
        print(
            "WS_THROUGHPUT conns=",
            n_conns,
            " secs=",
            secs,
            " ok=",
            ok_tot,
            " err=",
            err_tot,
            " msg_per_s=",
            rps,
            " mb_per_s=",
            mbps,
        )
        return True

    _ = run(_entry)


struct _OlWorkerArg(Deinitable, Movable):
    var host: String
    var port: Int
    var path: String
    var payload: Bytes
    var hist_ptr: MutPointer[HdrLatencyHistogram, MutUnsafeUntrackedOrigin]
    var start_ns: UInt64
    var interval_ns: UInt64
    var n_workers: Int
    var worker_idx: Int
    var total_msgs: Int
    var ok_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]
    var err_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        host: String,
        port: Int,
        path: String,
        var payload: Bytes,
        hist_ptr: MutPointer[HdrLatencyHistogram, MutUnsafeUntrackedOrigin],
        start_ns: UInt64,
        interval_ns: UInt64,
        n_workers: Int,
        worker_idx: Int,
        total_msgs: Int,
        ok_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
        err_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
    ):
        self.host = host
        self.port = port
        self.path = path
        self.payload = payload^
        self.hist_ptr = hist_ptr
        self.start_ns = start_ns
        self.interval_ns = interval_ns
        self.n_workers = n_workers
        self.worker_idx = worker_idx
        self.total_msgs = total_msgs
        self.ok_ptr = ok_ptr
        self.err_ptr = err_ptr


def _ol_worker(mut io: FiberIo[DefaultProactor], var arg: _OlWorkerArg) raises:
    var tcp = TcpStream.connect(io, SockAddr.loopback(UInt16(arg.port)))
    with tcp^.closing(io) as s:
        var codec = WsFrameCodec(WsConfig(), is_server=False)
        _ws_handshake(io, s[], arg.host, arg.port, arg.path, codec)

        var mask: Array[UInt8, 4] = [0x11, 0x22, 0x33, 0x44]
        var wire = BytesMut(capacity=16 + len(arg.payload))
        WsFrameCodec.encode_frame(
            wire,
            True,
            WS_OPCODE_TEXT,
            arg.payload.as_span(),
            Optional(mask.copy()),
        )
        var close_wire = BytesMut(capacity=16)
        WsFrameCodec.encode_message(
            close_wire, WsMessage.close(1000, ""), Optional(mask.copy())
        )

        var scratch = List[UInt8](capacity=4096)
        scratch.resize(4096, UInt8(0))
        var hptr = arg.hist_ptr
        var okp = arg.ok_ptr
        var errp = arg.err_ptr

        # Warmup 32 roundtrips
        for _ in range(32):
            _ = _ws_roundtrip(io, s[], codec, wire.as_span(), scratch)

        var idx = arg.worker_idx
        while idx < arg.total_msgs:
            var sched_ns = arg.start_ns + UInt64(idx) * arg.interval_ns
            var now_ns = UInt64(perf_counter_ns())
            if sched_ns > now_ns:
                io.sleep(Duration.ns(sched_ns - now_ns))
            try:
                _ = _ws_roundtrip(io, s[], codec, wire.as_span(), scratch)
                var done_ns = UInt64(perf_counter_ns())
                hptr[].record_open_loop(sched_ns, done_ns)
                okp[] += 1
            except:
                errp[] += 1
            idx += arg.n_workers

        try:
            _ = s[].send_all(io, close_wire.as_span())
        except:
            pass


def _run_open_loop(
    host: String,
    port: Int,
    path: String,
    conns: Int,
    rate: Int,
    secs: Int,
    payload_bytes: Int,
) raises:
    var n_conns = conns if conns >= 1 else 1
    var target_rate = rate if rate >= 1 else 1000
    var dur_secs = secs if secs >= 1 else 5
    var total_msgs = target_rate * dur_secs
    var interval_ns = UInt64(1_000_000_000 // target_rate)
    var psize = payload_bytes if payload_bytes >= 1 else 32
    var raw = List[UInt8](capacity=psize)
    for i in range(psize):
        raw.append(UInt8(ord("a") + (i % 26)))
    var payload = Bytes.copy_from(Span(raw))

    def _entry(
        mut io: FiberIo[DefaultProactor],
    ) raises {
        imm host,
        imm port,
        imm path,
        imm payload,
        imm n_conns,
        imm target_rate,
        imm total_msgs,
        imm interval_ns,
    } -> Bool:
        var hists = List[HdrLatencyHistogram](capacity=n_conns)
        var ok_counts = List[Int](length=n_conns, fill=0)
        var err_counts = List[Int](length=n_conns, fill=0)
        for _ in range(n_conns):
            hists.append(HdrLatencyHistogram())

        var grp = IoGroup.for_io(io)
        var start_ns = UInt64(perf_counter_ns()) + UInt64(50_000_000)
        for i in range(n_conns):
            var hp = Pointer(to=hists[i]).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            var op = Pointer(to=ok_counts[i]).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            var ep = Pointer(to=err_counts[i]).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            grp.spawn(
                io,
                _OlWorkerArg(
                    host,
                    port,
                    path,
                    payload.copy(),
                    hp,
                    start_ns,
                    interval_ns,
                    n_conns,
                    i,
                    total_msgs,
                    op,
                    ep,
                ),
                _ol_worker,
                usable_stack_bytes=256 * 1024,
            )
        grp^.wait_all_raising(io)
        var end_ns = UInt64(perf_counter_ns())

        var merged = HdrLatencyHistogram()
        var ok_tot = 0
        var err_tot = 0
        for i in range(n_conns):
            merged.merge(hists[i])
            ok_tot += ok_counts[i]
            err_tot += err_counts[i]

        var elapsed_s = Float64(end_ns - start_ns) / 1e9
        var achieved_rps = Float64(ok_tot) / elapsed_s
        print(
            "WS_OPEN_LOOP target_rps=",
            target_rate,
            " achieved_rps=",
            achieved_rps,
            " ok=",
            ok_tot,
            " err=",
            err_tot,
            " p50_us=",
            Float64(merged.percentile_ns(50.0)) / 1000.0,
            " p99_us=",
            Float64(merged.percentile_ns(99.0)) / 1000.0,
            " p999_us=",
            Float64(merged.percentile_ns(99.9)) / 1000.0,
        )
        return True

    _ = run(_entry)


def main() raises:
    var args = argv()
    var mode = String("throughput")
    var host = String("127.0.0.1")
    var port = 0
    var path = String("/ws")
    var conns = 32
    var warmup = 3
    var secs = 10
    var rate = 10000
    var payload_bytes = 32

    var i = 1
    while i < len(args):
        var a = String(args[i])
        if a == "--mode" and i + 1 < len(args):
            mode = String(args[i + 1])
            i += 2
        elif a == "--host" and i + 1 < len(args):
            host = String(args[i + 1])
            i += 2
        elif a == "--port" and i + 1 < len(args):
            port = _parse_int(String(args[i + 1]), 0)
            i += 2
        elif a == "--path" and i + 1 < len(args):
            path = String(args[i + 1])
            i += 2
        elif a == "--conns" and i + 1 < len(args):
            conns = _parse_int(String(args[i + 1]), 32)
            i += 2
        elif a == "--warmup" and i + 1 < len(args):
            warmup = _parse_int(String(args[i + 1]), 3)
            i += 2
        elif a == "--secs" and i + 1 < len(args):
            secs = _parse_int(String(args[i + 1]), 10)
            i += 2
        elif a == "--rate" and i + 1 < len(args):
            rate = _parse_int(String(args[i + 1]), 10000)
            i += 2
        elif a == "--payload-bytes" and i + 1 < len(args):
            payload_bytes = _parse_int(String(args[i + 1]), 32)
            i += 2
        else:
            i += 1

    if port <= 0:
        raise Error("--port is required")

    if mode == "open-loop":
        _run_open_loop(host, port, path, conns, rate, secs, payload_bytes)
    else:
        _run_throughput(host, port, path, conns, warmup, secs, payload_bytes)
