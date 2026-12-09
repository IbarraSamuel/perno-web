"""Compile-fail fixture: moving `Multipart` while a `MultipartField` borrows it must fail."""

from perno.io.traits import EagerIo
from perno_http.headers import HeaderId
from perno_http.request import Request
from perno_web.extract import RequestParts
from perno_web.form_multipart import Multipart


def main() raises:
    var io = EagerIo()
    var req = (
        Request.builder()
        .method("POST")
        .uri("/upload")
        .header(HeaderId.CONTENT_TYPE, "multipart/form-data; boundary=BOUND")
        .body(
            "--BOUND\r\nContent-Disposition: form-data;"
            ' name="a"\r\n\r\nhi\r\n--BOUND--\r\n'
        )
        .build()
    )
    var parts, body = RequestParts.from_request(req^)
    var mp = Multipart.from_request(io, parts, body^)
    var f_opt = mp.next_field()
    # Must fail to compile: `f_opt` holds `MultipartField[origin_of(mp)]`,
    # so `mp` cannot be moved/dropped while `f_opt` is still used below.
    var moved = mp^
    _ = moved^
    if case .some(var f) = f_opt^:
        _ = f.bytes()
