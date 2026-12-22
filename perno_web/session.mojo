"""Signed & encrypted cookies (`CookieKeyRing`, `SignedCookieJar`, `EncryptedCookieJar`) and async sessions (`SessionStore`, `InMemorySessionStore`, `SessionLayer`, `Session`).

Security properties:
  - HKDF-SHA256 domain separation per purpose (`perno-web-cookie-sign-v1`, `perno-web-cookie-enc-v1`)
  - Anti-transplant binding (`HMAC-SHA256(key, name || 0x00 || value)` & AEAD AAD = `name || 0x00 || scope`)
  - XChaCha20-Poly1305 with 192-bit `io.io_fill_random` nonces (`<= 4096 B` pre-decode cap)
  - Zero-downtime key rotation (`CookieKeyRing`) with `perno.spi.secure_zero` on `__deinit__`
  - 128-bit `io.io_fill_random` session IDs, `.regenerate_id()`, DST `io.io_now_ns()` TTL & LRU cap
"""

from std.atomic import Atomic, Ordering
from std.builtin.rebind import downcast, rebind_var
from std.collections import Array, Dict, List, Span
from std.memory import (
    Allocation,
    ArcPointer,
    Layout,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from perno import Duration, StopToken
from perno.bytes import Bytes, BytesMut, validate_utf8
from perno.service import Layer, Service
from perno.spi import (
    Io,
    Send,
    Sync,
    constant_time_eq,
    cpu_relax as _cpu_relax,
    random_u64,
    secure_zero,
)
from perno_http import HeaderId, HttpError, Request, Response
from perno_web._fmt import append_hex_bytes
from perno_web._crypto import (
    SecretKey32,
    base64url_decode,
    base64url_encode,
    hkdf_derive_key32,
    hmac_sha256,
    hmac_sha256_verify,
    xchacha20_poly1305_open,
    xchacha20_poly1305_seal,
)
from perno_web.cookies import Cookie, CookieJar, Cookies, SameSite
from perno_web.error import Rejection, WebError, WebErrorCode
from perno_web.extract import FromRequestParts, RequestParts
from perno_web.response import BodyLimitAware


comptime COOKIE_MAX_VALUE_BYTES: Int = 4096
comptime SESSION_DEFAULT_MAX_SESSIONS: Int = 100_000
comptime SESSION_DEFAULT_MAX_BYTES: Int = 16 * 1024
comptime _COOKIE_SIGN_INFO: StaticString = "perno-web-cookie-sign-v1"
comptime _COOKIE_ENC_INFO: StaticString = "perno-web-cookie-enc-v1"


# ===-----------------------------------------------------------------------===#
# CookieKeyRing (Zero-Downtime Key Rotation + secure_zero on Drop)
# ===-----------------------------------------------------------------------===#


struct _KeySlot(Copyable, Deinitable, Movable, Send, Sync):
    var kid: String
    var master: SecretKey32
    var sign_key: SecretKey32
    var enc_key: SecretKey32

    def __init__(out self, var kid: String, master: SecretKey32):
        self.kid = kid^
        self.master = master.copy()
        var empty_salt = Span[UInt8, ImmStaticOrigin]()
        self.sign_key = SecretKey32(
            hkdf_derive_key32(
                self.master.as_span(), empty_salt, _COOKIE_SIGN_INFO.as_bytes()
            )
        )
        self.enc_key = SecretKey32(
            hkdf_derive_key32(
                self.master.as_span(), empty_salt, _COOKIE_ENC_INFO.as_bytes()
            )
        )

    def __init__(out self, *, copy: Self):
        self.kid = copy.kid
        self.master = copy.master.copy()
        self.sign_key = copy.sign_key.copy()
        self.enc_key = copy.enc_key.copy()


def _validate_kid(kid: StringSpan) raises WebError:
    var b = kid.as_bytes()
    if len(b) == 0 or len(b) > 32:
        raise WebError.simple(
            WebErrorCode.INVALID_COOKIE, "cookie key id must be 1..32 bytes"
        )
    for i in range(len(b)):
        var c = b[i]
        var ok = (
            (c >= UInt8(ord("a")) and c <= UInt8(ord("z")))
            or (c >= UInt8(ord("A")) and c <= UInt8(ord("Z")))
            or (c >= UInt8(ord("0")) and c <= UInt8(ord("9")))
            or c == UInt8(ord("-"))
            or c == UInt8(ord("_"))
        )
        if not ok:
            raise WebError.simple(
                WebErrorCode.INVALID_COOKIE,
                "cookie key id must be ASCII alphanumeric/-/_",
            )


struct CookieKeyRing(Copyable, Deinitable, Movable, Send, Sync):
    """Rotating key ring deriving domain-separated signing & encryption subkeys via HKDF-SHA256.
    """

    var _primary: _KeySlot
    var _previous: List[_KeySlot]

    def __init__(
        out self, primary_master: Span[UInt8, _], kid: StringSpan = "v1"
    ) raises WebError:
        _validate_kid(kid)
        var sk: SecretKey32
        try:
            sk = SecretKey32.from_span(primary_master)
        except:
            raise WebError.simple(
                WebErrorCode.INVALID_COOKIE,
                "CookieKeyRing master secret must be 32 bytes",
            )
        self._primary = _KeySlot(String(kid), sk)
        self._previous = List[_KeySlot]()

    def __init__(out self, *, copy: Self):
        self._primary = copy._primary.copy()
        self._previous = copy._previous.copy()

    @staticmethod
    def random[
        I: Io
    ](mut io: I, kid: StringSpan = "v1") raises WebError -> Self:
        var buf = Array[UInt8, 32](fill=UInt8(0))
        try:
            io.io_fill_random(Span(buf))
        except err:
            raise WebError.from_io_error(err, "failed to generate cookie key")
        var ring = Self(Span(buf), kid)
        secure_zero(Span(buf))
        return ring^

    def rotate(
        mut self, new_master: Span[UInt8, _], new_kid: StringSpan
    ) raises WebError:
        """Promotes `new_master` as primary while retaining prior keys for verification/decryption.
        """
        _validate_kid(new_kid)
        var sk: SecretKey32
        try:
            sk = SecretKey32.from_span(new_master)
        except:
            raise WebError.simple(
                WebErrorCode.INVALID_COOKIE,
                "CookieKeyRing master secret must be 32 bytes",
            )
        self._previous.append(self._primary.copy())
        self._primary = _KeySlot(String(new_kid), sk)

    @inline(.always)
    def primary_kid(ref self) -> ref[self] String:
        return self._primary.kid

    @inline(.always)
    def key_count(self) -> Int:
        return 1 + len(self._previous)

    def _find_slot_idx(self, kid: Span[UInt8, _]) -> Int:
        if self._primary.kid.as_bytes() == kid:
            return 0
        for i in range(len(self._previous)):
            if self._previous[i].kid.as_bytes() == kid:
                return i + 1
        return -1


# ===-----------------------------------------------------------------------===#
# SignedCookieJar (HKDF + HMAC-SHA256 Over `name || 0x00 || value`)
# ===-----------------------------------------------------------------------===#


def _build_signed_mac_input(
    name: Span[UInt8, _], value: Span[UInt8, _]
) -> BytesMut:
    var bm = BytesMut(capacity=len(name) + 1 + len(value))
    bm.extend(name)
    bm.push(UInt8(0))
    bm.extend(value)
    return bm^


struct SignedCookieJar(Copyable, Deinitable, Movable, Send):
    """HMAC-SHA256 authenticated cookie jar with anti-transplant `name || 0x00 || value` binding.
    """

    var jar: CookieJar
    var _keys: CookieKeyRing

    def __init__(out self, var jar: CookieJar, keys: CookieKeyRing):
        self.jar = jar^
        self._keys = keys.copy()

    def __init__(out self, cookies: Cookies, keys: CookieKeyRing):
        self.jar = cookies.jar.copy()
        self._keys = keys.copy()

    def __init__(out self, *, copy: Self):
        self.jar = copy.jar.copy()
        self._keys = copy._keys.copy()

    def sign_value(
        self, name: StringSpan, value: StringSpan
    ) raises WebError -> String:
        """Produces a domain-separated, anti-transplant signed cookie value (`<= 4096 B`).
        """
        var mac_in = _build_signed_mac_input(name.as_bytes(), value.as_bytes())
        var tag = hmac_sha256(
            self._keys._primary.sign_key.as_span(), mac_in.as_span()
        )
        var tag_b64 = base64url_encode(Span(tag))
        var val_b64 = base64url_encode(value.as_bytes())
        var encoded = String(
            self._keys._primary.kid, ".", tag_b64, ".", val_b64
        )
        if encoded.byte_length() > COOKIE_MAX_VALUE_BYTES:
            raise WebError.simple(
                WebErrorCode.INVALID_COOKIE,
                "signed cookie exceeds 4096 byte limit",
            )
        return encoded^

    def verify_value(
        self, name: StringSpan, encoded: StringSpan
    ) -> Optional[String]:
        """Verifies a signed cookie value against `CookieKeyRing` and rejects transplants/tampering.
        """
        var sp = encoded.as_bytes()
        var n = len(sp)
        if n == 0 or n > COOKIE_MAX_VALUE_BYTES:
            return None
        var dot1 = -1
        var dot2 = -1
        for i in range(n):
            if sp[i] == UInt8(ord(".")):
                if dot1 < 0:
                    dot1 = i
                elif dot2 < 0:
                    dot2 = i
                else:
                    return None
        if dot1 <= 0 or dot2 <= dot1 + 1 or dot2 >= n:
            return None

        var kid_sp = sp.unsafe_subspan(offset=0, length=dot1)
        var tag_sp = sp.unsafe_subspan(
            offset=dot1 + 1, length=dot2 - (dot1 + 1)
        )
        var val_sp = sp.unsafe_subspan(offset=dot2 + 1, length=n - (dot2 + 1))

        var slot_idx = self._keys._find_slot_idx(kid_sp)
        if slot_idx < 0:
            return None

        var tag_raw: List[UInt8]
        var val_raw: List[UInt8]
        try:
            tag_raw = base64url_decode(tag_sp)
            val_raw = base64url_decode(val_sp)
        except:
            return None
        if len(tag_raw) != 32 or not validate_utf8(Span(val_raw)):
            return None

        var mac_in = _build_signed_mac_input(name.as_bytes(), Span(val_raw))
        var ok: Bool
        if slot_idx == 0:
            ok = hmac_sha256_verify(
                self._keys._primary.sign_key.as_span(),
                mac_in.as_span(),
                Span(tag_raw),
            )
        else:
            ok = hmac_sha256_verify(
                self._keys._previous[slot_idx - 1].sign_key.as_span(),
                mac_in.as_span(),
                Span(tag_raw),
            )
        if not ok:
            return None
        return Optional(String(unsafe_from_utf8=Span(val_raw)))

    def add(mut self, var cookie: Cookie) raises WebError:
        var signed = self.sign_value(cookie.name, cookie.value)
        cookie.value = signed^
        self.jar.add(cookie^)

    def get(self, name: StringSpan) -> Optional[String]:
        var raw_opt = self.jar.get(name)
        guard case .some(raw) = raw_opt else:
            return None
        return self.verify_value(name, raw)

    def remove(
        mut self,
        name: StringSpan,
        var path: Optional[String] = Optional(String("/")),
        var domain: Optional[String] = None,
        secure: Bool = True,
    ) raises WebError:
        self.jar.remove(name, path^, domain^, secure=secure)

    def apply_to_response(self, mut resp: Response) raises WebError:
        self.jar.apply_to(resp)


# ===-----------------------------------------------------------------------===#
# EncryptedCookieJar (XChaCha20-Poly1305, 192-bit Nonce, Name+Scope AAD)
# ===-----------------------------------------------------------------------===#


def _build_enc_aad(name: Span[UInt8, _], scope: Span[UInt8, _]) -> BytesMut:
    var bm = BytesMut(capacity=len(name) + 1 + len(scope))
    bm.extend(name)
    bm.push(UInt8(0))
    bm.extend(scope)
    return bm^


struct EncryptedCookieJar(Copyable, Deinitable, Movable, Send):
    """Confidential + authenticated cookie jar using `XChaCha20-Poly1305` with 192-bit random nonces.
    """

    var jar: CookieJar
    var _keys: CookieKeyRing

    def __init__(out self, var jar: CookieJar, keys: CookieKeyRing):
        self.jar = jar^
        self._keys = keys.copy()

    def __init__(out self, cookies: Cookies, keys: CookieKeyRing):
        self.jar = cookies.jar.copy()
        self._keys = keys.copy()

    def __init__(out self, *, copy: Self):
        self.jar = copy.jar.copy()
        self._keys = copy._keys.copy()

    def encrypt_value[
        I: Io
    ](
        self,
        mut io: I,
        name: StringSpan,
        plaintext: StringSpan,
        scope: StringSpan = "/",
    ) raises WebError -> String:
        var pt_bytes = plaintext.as_bytes()
        # Pre-check approximate encoded length before allocating/encrypting.
        if (len(pt_bytes) + 40) * 4 // 3 + 36 > COOKIE_MAX_VALUE_BYTES:
            raise WebError.simple(
                WebErrorCode.INVALID_COOKIE,
                "encrypted cookie exceeds 4096 byte limit",
            )
        var nonce24 = Array[UInt8, 24](fill=UInt8(0))
        try:
            io.io_fill_random(Span(nonce24))
        except err:
            raise WebError.from_io_error(
                err, "failed to generate XChaCha20 nonce"
            )
        var aad = _build_enc_aad(name.as_bytes(), scope.as_bytes())
        var blob = BytesMut(capacity=24 + len(pt_bytes) + 16)
        blob.extend(Span(nonce24))
        xchacha20_poly1305_seal(
            self._keys._primary.enc_key.as_span(),
            Span(nonce24),
            aad.as_span(),
            pt_bytes,
            blob,
        )
        var encoded = String(
            self._keys._primary.kid, ".", base64url_encode(blob.as_span())
        )
        if encoded.byte_length() > COOKIE_MAX_VALUE_BYTES:
            raise WebError.simple(
                WebErrorCode.INVALID_COOKIE,
                "encrypted cookie exceeds 4096 byte limit",
            )
        return encoded^

    def decrypt_value(
        self,
        name: StringSpan,
        encoded: StringSpan,
        scope: StringSpan = "/",
    ) -> Optional[String]:
        var sp = encoded.as_bytes()
        var n = len(sp)
        if n == 0 or n > COOKIE_MAX_VALUE_BYTES:
            return None
        var dot = -1
        for i in range(n):
            if sp[i] == UInt8(ord(".")):
                dot = i
                break
        if dot <= 0 or dot >= n - 1:
            return None
        var kid_sp = sp.unsafe_subspan(offset=0, length=dot)
        var payload_sp = sp.unsafe_subspan(offset=dot + 1, length=n - (dot + 1))

        var slot_idx = self._keys._find_slot_idx(kid_sp)
        if slot_idx < 0:
            return None

        var blob: List[UInt8]
        try:
            blob = base64url_decode(payload_sp)
        except:
            return None
        if len(blob) < 24 + 16:
            return None

        var nonce24_arr = Array[UInt8, 24](fill=UInt8(0))
        for i in range(24):
            nonce24_arr[i] = blob[i]
        var ct_tag = Span(blob).unsafe_subspan(offset=24, length=len(blob) - 24)
        var aad = _build_enc_aad(name.as_bytes(), scope.as_bytes())
        var pt = BytesMut(capacity=len(ct_tag) - 16)
        var ok: Bool
        if slot_idx == 0:
            ok = xchacha20_poly1305_open(
                self._keys._primary.enc_key.as_span(),
                Span(nonce24_arr),
                aad.as_span(),
                ct_tag,
                pt,
            )
        else:
            ok = xchacha20_poly1305_open(
                self._keys._previous[slot_idx - 1].enc_key.as_span(),
                Span(nonce24_arr),
                aad.as_span(),
                ct_tag,
                pt,
            )
        if not ok or not validate_utf8(pt.as_span()):
            return None
        return Optional(String(unsafe_from_utf8=pt.as_span()))

    def add[
        I: Io
    ](
        mut self,
        mut io: I,
        var cookie: Cookie,
        scope: StringSpan = "/",
    ) raises WebError:
        var enc = self.encrypt_value(io, cookie.name, cookie.value, scope)
        cookie.value = enc^
        self.jar.add(cookie^)

    def get(
        self, name: StringSpan, scope: StringSpan = "/"
    ) -> Optional[String]:
        var raw_opt = self.jar.get(name)
        guard case .some(raw) = raw_opt else:
            return None
        return self.decrypt_value(name, raw, scope)

    def remove(
        mut self,
        name: StringSpan,
        var path: Optional[String] = Optional(String("/")),
        var domain: Optional[String] = None,
        secure: Bool = True,
    ) raises WebError:
        self.jar.remove(name, path^, domain^, secure=secure)

    def apply_to_response(self, mut resp: Response) raises WebError:
        self.jar.apply_to(resp)


# ===-----------------------------------------------------------------------===#
# SessionData, SessionStore Trait, & InMemorySessionStore (DST TTL + LRU Cap)
# ===-----------------------------------------------------------------------===#


struct SessionData(Copyable, Defaultable, Deinitable, Movable, Send):
    """Serializable key-value bag stored for a single session (bounded by `max_session_bytes`).
    """

    var entries: Dict[String, String]

    def __init__(out self):
        self.entries = Dict[String, String]()

    def __init__(out self, *, copy: Self):
        self.entries = copy.entries.copy()

    def estimated_bytes(self) -> Int:
        var total = 0
        for item in self.entries.items():
            total += item.key.byte_length() + item.value.byte_length() + 8
        return total

    def get(self, key: StringSpan) -> Optional[String]:
        var k = String(key)
        if k in self.entries:
            try:
                return Optional(self.entries[k])
            except:
                return None
        return None

    def set(
        mut self,
        key: StringSpan,
        value: StringSpan,
        max_bytes: Int = SESSION_DEFAULT_MAX_BYTES,
    ) raises WebError:
        var k = String(key)
        var v = String(value)
        var added = k.byte_length() + v.byte_length() + 8
        var prev = 0
        if k in self.entries:
            try:
                prev = k.byte_length() + self.entries[k].byte_length() + 8
            except:
                prev = 0
        if self.estimated_bytes() - prev + added > max_bytes:
            raise WebError.simple(
                WebErrorCode.SESSION_ERROR,
                "session data exceeds max_session_bytes",
            )
        self.entries[k^] = v^

    def remove(mut self, key: StringSpan):
        var k = String(key)
        if k in self.entries:
            try:
                _ = self.entries.pop(k)
            except:
                pass

    def clear(mut self):
        self.entries.clear()


trait SessionStore(Copyable & Deinitable & Send & Sync):
    """Pluggable async session storage backend (`load`/`save`/`delete`)."""

    def load[
        I: Io
    ](
        self, mut io: I, session_id: StringSpan, stop_token: StopToken
    ) raises WebError -> Optional[SessionData]:
        ...

    def save[
        I: Io
    ](
        self,
        mut io: I,
        session_id: StringSpan,
        data: SessionData,
        ttl: Duration,
        stop_token: StopToken,
    ) raises WebError:
        ...

    def delete[
        I: Io
    ](
        self, mut io: I, session_id: StringSpan, stop_token: StopToken
    ) raises WebError:
        ...


struct _MemSessionEntry(Copyable, Deinitable, Movable):
    var id: String
    var id_hash: UInt64
    var data: SessionData
    var expires_at_ns: UInt64
    var prev: Int
    var next: Int
    var active: Bool
    var next_free: Int

    def __init__(
        out self,
        var id: String,
        id_hash: UInt64,
        var data: SessionData,
        expires_at_ns: UInt64,
    ):
        self.id = id^
        self.id_hash = id_hash
        self.data = data^
        self.expires_at_ns = expires_at_ns
        self.prev = -1
        self.next = -1
        self.active = True
        self.next_free = -1

    def __init__(out self, *, copy: Self):
        self.id = copy.id
        self.id_hash = copy.id_hash
        self.data = copy.data.copy()
        self.expires_at_ns = copy.expires_at_ns
        self.prev = copy.prev
        self.next = copy.next
        self.active = copy.active
        self.next_free = copy.next_free


comptime _MEM_INDEX_EMPTY: Int = -1
comptime _MEM_INDEX_TOMBSTONE: Int = -2


struct _MemSessionShard(Defaultable, Deinitable, not Movable):
    """O(1) hash-indexed + O(1) doubly-linked LRU session bucket guarded by a spinlock.
    """

    var lock: Atomic[UInt8]
    var max_entries: Int
    var count: Int
    var head: Int
    var tail: Int
    var free_head: Int
    var entries: List[_MemSessionEntry]
    var index: List[Int]
    var index_tombstones: Int

    def __init__(out self):
        self.lock = Atomic[UInt8](0)
        self.max_entries = 6250
        self.count = 0
        self.head = -1
        self.tail = -1
        self.free_head = -1
        self.entries = List[_MemSessionEntry]()
        self.index = List[Int]()
        self.index_tombstones = 0

    @inline(.always)
    def acquire(mut self):
        while True:
            var expected: UInt8 = 0
            if self.lock.compare_exchange[
                success_ordering=Ordering.acquire,
                failure_ordering=Ordering.relaxed,
            ](expected, UInt8(1)):
                return
            _cpu_relax()

    @inline(.always)
    def release(mut self):
        self.lock.store[ordering=Ordering.release](UInt8(0))

    @inline(.always)
    def _lru_unlink(mut self, idx: Int):
        var p = self.entries[idx].prev
        var n = self.entries[idx].next
        if p >= 0:
            self.entries[p].next = n
        else:
            self.head = n
        if n >= 0:
            self.entries[n].prev = p
        else:
            self.tail = p
        self.entries[idx].prev = -1
        self.entries[idx].next = -1

    @inline(.always)
    def _lru_push_front(mut self, idx: Int):
        var old_head = self.head
        self.entries[idx].prev = -1
        self.entries[idx].next = old_head
        if old_head >= 0:
            self.entries[old_head].prev = idx
        else:
            self.tail = idx
        self.head = idx

    @inline(.always)
    def _lru_move_front(mut self, idx: Int):
        if self.head == idx:
            return
        self._lru_unlink(idx)
        self._lru_push_front(idx)

    def _rehash(mut self, new_cap: Int):
        var cap = 16
        while cap < new_cap:
            cap <<= 1
        var tbl = List[Int](capacity=cap)
        tbl.resize(cap, _MEM_INDEX_EMPTY)
        var mask = UInt64(cap - 1)
        var cur = self.head
        while cur >= 0:
            var slot = Int(self.entries[cur].id_hash & mask)
            while tbl[slot] != _MEM_INDEX_EMPTY:
                slot = (slot + 1) & Int(mask)
            tbl[slot] = cur
            cur = self.entries[cur].next
        self.index = tbl^
        self.index_tombstones = 0

    def _ensure_index_capacity(mut self):
        var cap = len(self.index)
        if cap == 0:
            self._rehash(32)
            return
        if (self.count + self.index_tombstones + 1) * 10 >= cap * 7:
            var next_cap = cap * 2 if (self.count * 2 >= cap) else cap
            self._rehash(next_cap)

    def _find_entry_and_slot(
        self, id_bytes: Span[UInt8, _], id_hash: UInt64
    ) -> Tuple[Int, Int]:
        var cap = len(self.index)
        if cap == 0:
            return (-1, -1)
        var mask = UInt64(cap - 1)
        var slot = Int(id_hash & mask)
        for _ in range(cap):
            var idx = self.index[slot]
            if idx == _MEM_INDEX_EMPTY:
                return (-1, -1)
            if idx >= 0:
                ref e = self.entries[idx]
                if e.id_hash == id_hash and constant_time_eq(
                    e.id.as_bytes(), id_bytes
                ):
                    return (idx, slot)
            slot = (slot + 1) & Int(mask)
        return (-1, -1)

    def _index_insert(mut self, idx: Int, id_hash: UInt64):
        self._ensure_index_capacity()
        var cap = len(self.index)
        var mask = UInt64(cap - 1)
        var slot = Int(id_hash & mask)
        var first_tomb = -1
        for _ in range(cap):
            var v = self.index[slot]
            if v == _MEM_INDEX_EMPTY:
                var target = first_tomb if first_tomb >= 0 else slot
                if first_tomb >= 0:
                    self.index_tombstones -= 1
                self.index[target] = idx
                return
            if v == _MEM_INDEX_TOMBSTONE and first_tomb < 0:
                first_tomb = slot
            slot = (slot + 1) & Int(mask)

    def _remove_entry(mut self, idx: Int, index_slot: Int):
        self._lru_unlink(idx)
        if index_slot >= 0 and index_slot < len(self.index):
            self.index[index_slot] = _MEM_INDEX_TOMBSTONE
            self.index_tombstones += 1
        else:
            var cap = len(self.index)
            if cap > 0:
                var mask = UInt64(cap - 1)
                var slot = Int(self.entries[idx].id_hash & mask)
                for _ in range(cap):
                    var v = self.index[slot]
                    if v == _MEM_INDEX_EMPTY:
                        break
                    if v == idx:
                        self.index[slot] = _MEM_INDEX_TOMBSTONE
                        self.index_tombstones += 1
                        break
                    slot = (slot + 1) & Int(mask)
        self.entries[idx].id = String()
        self.entries[idx].data.clear()
        self.entries[idx].active = False
        self.entries[idx].next_free = self.free_head
        self.free_head = idx
        self.count -= 1
        var cap = len(self.index)
        if cap > 0 and self.index_tombstones * 4 > cap:
            var target = cap if self.count * 2 >= cap else (cap // 2)
            if target < 32:
                target = 32
            self._rehash(target)

    def _evict_one_expired_or_lru(mut self, now_ns: UInt64):
        # Bounded O(1) scan of up to 4 LRU-tail nodes to prefer evicting expired entries first.
        var cur = self.tail
        var inspected = 0
        while cur >= 0 and inspected < 4:
            var prev_node = self.entries[cur].prev
            if self.entries[cur].expires_at_ns <= now_ns:
                self._remove_entry(cur, -1)
                return
            cur = prev_node
            inspected += 1
        if self.tail >= 0:
            self._remove_entry(self.tail, -1)


comptime _MEM_SESSION_BUCKETS: Int = 16


@inline(.always)
def _sess_rotl64(v: UInt64, b: UInt64) -> UInt64:
    return (v << b) | (v >> (UInt64(64) - b))


@inline(.always)
def _sess_sipround(
    mut v0: UInt64, mut v1: UInt64, mut v2: UInt64, mut v3: UInt64
):
    v0 += v1
    v1 = _sess_rotl64(v1, 13)
    v1 ^= v0
    v0 = _sess_rotl64(v0, 32)
    v2 += v3
    v3 = _sess_rotl64(v3, 16)
    v3 ^= v2
    v0 += v3
    v3 = _sess_rotl64(v3, 21)
    v3 ^= v0
    v2 += v1
    v1 = _sess_rotl64(v1, 17)
    v1 ^= v2
    v2 = _sess_rotl64(v2, 32)


@inline(.always)
def _session_siphash13(k0: UInt64, k1: UInt64, id: Span[UInt8, _]) -> UInt64:
    """Keyed SipHash-1-3 over `id` (prevents bucket-pinning & hash-flooding DoS).
    """
    var v0 = UInt64(0x736F6D6570736575) ^ k0
    var v1 = UInt64(0x646F72616E646F6D) ^ k1
    var v2 = UInt64(0x6C7967656E657261) ^ k0
    var v3 = UInt64(0x7465646279746573) ^ k1
    var n = len(id)
    var i = 0
    while i + 8 <= n:
        var m = (
            UInt64(id[i])
            | (UInt64(id[i + 1]) << 8)
            | (UInt64(id[i + 2]) << 16)
            | (UInt64(id[i + 3]) << 24)
            | (UInt64(id[i + 4]) << 32)
            | (UInt64(id[i + 5]) << 40)
            | (UInt64(id[i + 6]) << 48)
            | (UInt64(id[i + 7]) << 56)
        )
        v3 ^= m
        _sess_sipround(v0, v1, v2, v3)
        v0 ^= m
        i += 8
    var b = UInt64(n & 0xFF) << 56
    var rem = n - i
    for j in range(rem):
        b |= UInt64(id[i + j]) << UInt64(j * 8)
    v3 ^= b
    _sess_sipround(v0, v1, v2, v3)
    v0 ^= b
    v2 ^= UInt64(0xFF)
    _sess_sipround(v0, v1, v2, v3)
    _sess_sipround(v0, v1, v2, v3)
    _sess_sipround(v0, v1, v2, v3)
    return v0 ^ v1 ^ v2 ^ v3


def _session_random_hash_key() -> Tuple[UInt64, UInt64]:
    var k0 = UInt64(0x5045524E4F534530)
    var k1 = UInt64(0x5045524E4F534531)
    try:
        k0 = random_u64()
        k1 = random_u64()
    except:
        pass
    return (k0, k1)


struct _InMemorySessionStoreInner(Defaultable, Deinitable, not Movable):
    var refcount: Atomic[Int]
    var max_sessions: Int
    var max_session_bytes: Int
    var active_buckets: Int
    var hash_k0: UInt64
    var hash_k1: UInt64
    var shards: MutPointer[_MemSessionShard, MutUnsafeUntrackedOrigin]

    def __init__(out self):
        self.refcount = Atomic[Int](1)
        self.max_sessions = SESSION_DEFAULT_MAX_SESSIONS
        self.max_session_bytes = SESSION_DEFAULT_MAX_BYTES
        self.active_buckets = _MEM_SESSION_BUCKETS
        var k0, k1 = _session_random_hash_key()
        self.hash_k0 = k0
        self.hash_k1 = k1
        var a = alloc(Layout[_MemSessionShard](length=_MEM_SESSION_BUCKETS))
        var p = a^.unsafe_leak()
        for i in range(_MEM_SESSION_BUCKETS):

            def _mk() -> _MemSessionShard:
                return _MemSessionShard()

            p.unsafe_offset(i).unsafe_write(init_with=_mk)
        self.shards = p

    def __deinit__(deinit self):
        for i in range(_MEM_SESSION_BUCKETS):
            self.shards.unsafe_offset(i).unsafe_deinit_pointee()
        dealloc(
            Allocation[_MemSessionShard](
                unsafe_owned_ptr=self.shards,
                layout=Layout[_MemSessionShard](length=_MEM_SESSION_BUCKETS),
            )
        )


@inline(.always)
def _session_bucket_and_hash(
    k0: UInt64, k1: UInt64, id: Span[UInt8, _], active_buckets: Int
) -> Tuple[Int, UInt64]:
    var h = _session_siphash13(k0, k1, id)
    var bidx = Int(h % UInt64(active_buckets))
    # Decorrelate per-bucket index hash from bucket selection bits.
    var h_entry = (h >> 4) ^ (h * UInt64(0x9E3779B97F4A7C15))
    return (bidx, h_entry)


struct InMemorySessionStore(SessionStore):
    """Thread-safe (`Send + Sync`), TSan-clean sharded in-memory `SessionStore` with O(1) hash+LRU and seeded hashing.
    """

    var _ptr: MutPointer[_InMemorySessionStoreInner, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        max_sessions: Int = SESSION_DEFAULT_MAX_SESSIONS,
        max_session_bytes: Int = SESSION_DEFAULT_MAX_BYTES,
    ):
        var a = alloc(Layout[_InMemorySessionStoreInner].single())
        var p = a^.unsafe_leak()

        def _mk() -> _InMemorySessionStoreInner:
            return _InMemorySessionStoreInner()

        p.unsafe_write(init_with=_mk)
        var eff_max = max_sessions if max_sessions > 0 else 1
        p[].max_sessions = eff_max
        p[].max_session_bytes = (
            max_session_bytes if max_session_bytes
            > 0 else SESSION_DEFAULT_MAX_BYTES
        )
        var nb = (
            eff_max if eff_max < _MEM_SESSION_BUCKETS else _MEM_SESSION_BUCKETS
        )
        p[].active_buckets = nb
        var base_cap = eff_max // nb
        var rem_cap = eff_max % nb
        for i in range(_MEM_SESSION_BUCKETS):
            if i < nb:
                p[].shards.unsafe_offset(i)[].max_entries = base_cap + (
                    1 if i < rem_cap else 0
                )
            else:
                p[].shards.unsafe_offset(i)[].max_entries = 0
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
                Allocation[_InMemorySessionStoreInner](
                    unsafe_owned_ptr=self._ptr,
                    layout=Layout[_InMemorySessionStoreInner].single(),
                )
            )

    def len(self) -> Int:
        """Returns approximate active entry count across all buckets."""
        var total = 0
        for b in range(_MEM_SESSION_BUCKETS):
            ref sh = self._ptr[].shards.unsafe_offset(b)[]
            sh.acquire()
            total += sh.count
            sh.release()
        return total

    def load[
        I: Io
    ](
        self, mut io: I, session_id: StringSpan, stop_token: StopToken
    ) raises WebError -> Optional[SessionData]:
        _ = stop_token
        var now_ns = io.io_now_ns()
        var id_bytes = session_id.as_bytes()
        var bidx, id_hash = _session_bucket_and_hash(
            self._ptr[].hash_k0,
            self._ptr[].hash_k1,
            id_bytes,
            self._ptr[].active_buckets,
        )
        ref sh = self._ptr[].shards.unsafe_offset(bidx)[]
        sh.acquire()
        var found: Optional[SessionData] = None
        var idx, slot = sh._find_entry_and_slot(id_bytes, id_hash)
        if idx >= 0:
            if sh.entries[idx].expires_at_ns <= now_ns:
                sh._remove_entry(idx, slot)
            else:
                sh._lru_move_front(idx)
                found = Optional(sh.entries[idx].data.copy())
        sh.release()
        return found^

    def save[
        I: Io
    ](
        self,
        mut io: I,
        session_id: StringSpan,
        data: SessionData,
        ttl: Duration,
        stop_token: StopToken,
    ) raises WebError:
        _ = stop_token
        if data.estimated_bytes() > self._ptr[].max_session_bytes:
            raise WebError.simple(
                WebErrorCode.SESSION_ERROR,
                "session data exceeds max_session_bytes",
            )
        var now_ns = io.io_now_ns()
        var exp_ns = now_ns + ttl.as_ns()
        var id_bytes = session_id.as_bytes()
        var bidx, id_hash = _session_bucket_and_hash(
            self._ptr[].hash_k0,
            self._ptr[].hash_k1,
            id_bytes,
            self._ptr[].active_buckets,
        )
        ref sh = self._ptr[].shards.unsafe_offset(bidx)[]
        sh.acquire()
        var idx, _ = sh._find_entry_and_slot(id_bytes, id_hash)
        if idx >= 0:
            sh.entries[idx].data = data.copy()
            sh.entries[idx].expires_at_ns = exp_ns
            sh._lru_move_front(idx)
        elif sh.max_entries > 0:
            while sh.count >= sh.max_entries:
                sh._evict_one_expired_or_lru(now_ns)
            var new_idx: Int
            if sh.free_head >= 0:
                new_idx = sh.free_head
                sh.free_head = sh.entries[new_idx].next_free
                sh.entries[new_idx] = _MemSessionEntry(
                    String(session_id), id_hash, data.copy(), exp_ns
                )
            else:
                new_idx = len(sh.entries)
                sh.entries.append(
                    _MemSessionEntry(
                        String(session_id), id_hash, data.copy(), exp_ns
                    )
                )
            sh._lru_push_front(new_idx)
            sh._index_insert(new_idx, id_hash)
            sh.count += 1
        sh.release()

    def delete[
        I: Io
    ](
        self, mut io: I, session_id: StringSpan, stop_token: StopToken
    ) raises WebError:
        _ = io
        _ = stop_token
        var id_bytes = session_id.as_bytes()
        var bidx, id_hash = _session_bucket_and_hash(
            self._ptr[].hash_k0,
            self._ptr[].hash_k1,
            id_bytes,
            self._ptr[].active_buckets,
        )
        ref sh = self._ptr[].shards.unsafe_offset(bidx)[]
        sh.acquire()
        var idx, slot = sh._find_entry_and_slot(id_bytes, id_hash)
        if idx >= 0:
            sh._remove_entry(idx, slot)
        sh.release()


# ===-----------------------------------------------------------------------===#
# Session Extractor & SessionLayer[S: SessionStore]
# ===-----------------------------------------------------------------------===#


struct _SessionHandleInner(Defaultable, Deinitable, Movable, Send):
    var id: Optional[String]
    var data: SessionData
    var max_bytes: Int
    var modified: Bool
    var regenerate: Bool
    var destroyed: Bool

    def __init__(out self):
        self.id = None
        self.data = SessionData()
        self.max_bytes = SESSION_DEFAULT_MAX_BYTES
        self.modified = False
        self.regenerate = False
        self.destroyed = False

    def __init__(
        out self,
        var id: Optional[String],
        var data: SessionData,
        max_bytes: Int,
    ):
        self.id = id^
        self.data = data^
        self.max_bytes = max_bytes
        self.modified = False
        self.regenerate = False
        self.destroyed = False


struct Session(Copyable, Deinitable, FromRequestParts, Movable, Send):
    """`FromRequestParts` session handle managed by `SessionLayer[S]`."""

    var _inner: ArcPointer[_SessionHandleInner]

    @doc_hidden
    def __init__(
        out self,
        var id: Optional[String],
        var data: SessionData,
        max_bytes: Int = SESSION_DEFAULT_MAX_BYTES,
    ):
        self._inner = ArcPointer(_SessionHandleInner(id^, data^, max_bytes))

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self._inner = copy._inner

    def id(self) -> Optional[String]:
        return self._inner[].id.copy()

    def get(self, key: StringSpan) -> Optional[String]:
        return self._inner[].data.get(key)

    def insert(self, key: StringSpan, value: StringSpan) raises WebError:
        self._inner[].data.set(key, value, max_bytes=self._inner[].max_bytes)
        self._inner[].modified = True
        self._inner[].destroyed = False

    def remove(self, key: StringSpan):
        self._inner[].data.remove(key)
        self._inner[].modified = True

    def clear(self):
        self._inner[].data.clear()
        self._inner[].modified = True

    def regenerate_id(self):
        """Rotates the session ID on response commit (session fixation defense).
        """
        self._inner[].regenerate = True
        self._inner[].modified = True

    def destroy(self):
        """Deletes the session from the store and emits a cookie removal header.
        """
        self._inner[].data.clear()
        self._inner[].destroyed = True
        self._inner[].modified = True

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        if case .some(s_ptr) = parts.extensions.get[Session]():
            return s_ptr[].copy()
        raise Rejection.internal("SessionLayer is not installed on this route")


struct SessionConfig(Copyable, Deinitable, Movable, Send, Sync):
    """Configuration for `SessionLayer` (secure defaults; configurable for non-TLS dev/tests).
    """

    var cookie_name: String
    var path: String
    var domain: Optional[String]
    var secure: Bool
    var http_only: Bool
    var same_site: SameSite
    var ttl: Duration
    var max_session_bytes: Int
    var key_ring: Optional[CookieKeyRing]

    def __init__(
        out self,
        *,
        var cookie_name: String = String("__Host-sid"),
        var path: String = String("/"),
        var domain: Optional[String] = None,
        secure: Bool = True,
        http_only: Bool = True,
        same_site: SameSite = SameSite.Lax,
        ttl: Duration = Duration.secs(3600),
        max_session_bytes: Int = SESSION_DEFAULT_MAX_BYTES,
        var key_ring: Optional[CookieKeyRing] = None,
    ):
        self.cookie_name = cookie_name^
        self.path = path^
        self.domain = domain^
        self.secure = secure
        self.http_only = http_only
        self.same_site = same_site
        self.ttl = ttl
        self.max_session_bytes = (
            max_session_bytes if max_session_bytes
            > 0 else SESSION_DEFAULT_MAX_BYTES
        )
        self.key_ring = key_ring^

    def __init__(out self, *, copy: Self):
        self.cookie_name = copy.cookie_name
        self.path = copy.path
        self.domain = copy.domain.copy()
        self.secure = copy.secure
        self.http_only = copy.http_only
        self.same_site = copy.same_site
        self.ttl = copy.ttl
        self.max_session_bytes = copy.max_session_bytes
        self.key_ring = copy.key_ring.copy()

    def validate(self) raises WebError:
        """Validates RFC 6265 cookie prefix and attribute invariants eagerly."""
        _ = Cookie.create(
            self.cookie_name,
            "v",
            http_only=self.http_only,
            secure=self.secure,
            same_site=Optional(self.same_site),
            path=Optional(self.path),
            domain=self.domain.copy(),
        )


def _generate_session_id[I: Io](mut io: I) raises WebError -> String:
    """Generates a 128-bit cryptographic random hex session ID via `io.io_fill_random`.
    """
    var raw = Array[UInt8, 16](fill=UInt8(0))
    try:
        io.io_fill_random(Span(raw))
    except err:
        raise WebError.from_io_error(err, "failed to generate session id")
    var out = List[UInt8](capacity=32)
    append_hex_bytes(Span(raw), out)
    secure_zero(Span(raw))
    return String(unsafe_from_utf8=Span(out))


@inline(.always)
def _call_inner_session[
    S: Service
](
    mut inner: S, mut io: Some[Io], var req: Request, tok: StopToken
) raises HttpError -> Response:
    comptime assert S.Request == Request, "SessionLayer requires Request"
    comptime assert S.Response == Response, "SessionLayer requires Response"
    comptime assert S.Error == HttpError, "SessionLayer requires HttpError"
    try:
        var raw = inner.call(io, rebind_var[S.Request](req^), tok)
        return rebind_var[Response](raw^)
    except err:
        raise rebind_var[HttpError](err^)


struct SessionService[Store: SessionStore, S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Send where conforms_to(S, Send),
    Service,
):
    """Middleware `Service` loading & committing `Session` via `Store`."""

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _store: Self.Store
    var _config: SessionConfig

    def __init__(
        out self,
        var inner: Self.S,
        store: Self.Store,
        config: SessionConfig,
    ):
        self._inner = inner^
        self._store = store.copy()
        self._config = config.copy()

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._store = copy._store.copy()
        self._config = copy._config.copy()

    def _extract_session_id(self, req: Request) -> Optional[String]:
        var cookies: Cookies
        try:
            cookies = Cookies.from_headers(req.headers)
        except:
            return None
        var raw_opt = cookies.get(self._config.cookie_name)
        guard case .some(raw) = raw_opt else:
            return None
        if case .some(ref kr) = self._config.key_ring:
            var sjar = SignedCookieJar(CookieJar(), kr)
            return sjar.verify_value(self._config.cookie_name, raw)
        if raw.byte_length() == 0 or raw.byte_length() > 128:
            return None
        return Optional(raw)

    def _format_cookie_value(self, sid: String) raises WebError -> String:
        if case .some(ref kr) = self._config.key_ring:
            var sjar = SignedCookieJar(CookieJar(), kr)
            return sjar.sign_value(self._config.cookie_name, sid)
        return sid

    def _run[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        var existing_id = self._extract_session_id(req)
        var loaded_id: Optional[String] = None
        var loaded_data = SessionData()
        if case .some(ref sid) = existing_id:
            try:
                var opt_d = self._store.load(io, sid, tok)
                if case .some(ref d) = opt_d:
                    loaded_id = Optional(sid)
                    loaded_data = d.copy()
            except:
                pass

        var session = Session(
            loaded_id.copy(), loaded_data^, self._config.max_session_bytes
        )
        _ = req.extensions.insert(session.copy())

        var resp: Response
        if body_limit >= 0:
            comptime if conforms_to(Self.S, BodyLimitAware):
                resp = (
                    Pointer(to=self._inner)
                    .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                    .call_with_body_limit(io, req^, tok, body_limit)
                )
            else:
                resp = _call_inner_session(self._inner, io, req^, tok)
        else:
            resp = _call_inner_session(self._inner, io, req^, tok)

        # Commit session mutations / regeneration / destruction.
        ref st = session._inner[]
        if st.destroyed:
            # Validate & format the removal cookie BEFORE mutating the store.
            var rm_hdr: String
            try:
                var rm = Cookie.removal(
                    self._config.cookie_name,
                    path=Optional(self._config.path),
                    domain=self._config.domain.copy(),
                    secure=self._config.secure,
                    http_only=self._config.http_only,
                    same_site=Optional(self._config.same_site),
                )
                rm_hdr = rm.format_set_cookie()
            except err:
                raise err.to_http_error()
            if case .some(ref old_id) = loaded_id:
                try:
                    self._store.delete(io, old_id, tok)
                except:
                    pass
            resp.headers.append(
                HeaderId.SET_COOKIE,
                Bytes.copy_from(rm_hdr.as_bytes()),
            )
        elif st.modified:
            # Validate SessionConfig cookie constraints BEFORE touching the store.
            try:
                self._config.validate()
            except err:
                raise err.to_http_error()

            var need_new_id = st.regenerate or not Bool(loaded_id)
            var commit_id: String
            var new_cookie_hdr = Optional[String](None)
            if need_new_id:
                try:
                    commit_id = _generate_session_id(io)
                    var wire_val = self._format_cookie_value(commit_id)
                    var c = Cookie.create(
                        self._config.cookie_name,
                        wire_val,
                        http_only=self._config.http_only,
                        secure=self._config.secure,
                        same_site=Optional(self._config.same_site),
                        path=Optional(self._config.path),
                        domain=self._config.domain.copy(),
                        max_age=Optional(
                            Int64(
                                self._config.ttl.as_ns()
                                // UInt64(1_000_000_000)
                            )
                        ),
                    )
                    new_cookie_hdr = Optional(c.format_set_cookie())
                except err:
                    raise err.to_http_error()
            else:
                commit_id = loaded_id.value()

            if need_new_id:
                if case .some(ref old_id) = loaded_id:
                    try:
                        self._store.delete(io, old_id, tok)
                    except:
                        pass
                st.id = Optional(commit_id)

            try:
                self._store.save(io, commit_id, st.data, self._config.ttl, tok)
            except err:
                raise err.to_http_error()

            if case .some(ref hdr_val) = new_cookie_hdr:
                resp.headers.append(
                    HeaderId.SET_COOKIE,
                    Bytes.copy_from(hdr_val.as_bytes()),
                )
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


struct SessionLayer[Store: SessionStore](
    Copyable, Deinitable, Layer, Movable, Send, Sync
):
    """Middleware `Layer` providing cookie-backed sessions over any `SessionStore`.
    """

    comptime Wrapped[S: Service] = SessionService[Self.Store, S]

    var store: Self.Store
    var config: SessionConfig

    def __init__(
        out self,
        store: Self.Store,
        config: SessionConfig = SessionConfig(),
    ):
        self.store = store.copy()
        self.config = config.copy()

    def __init__(out self, *, copy: Self):
        self.store = copy.store.copy()
        self.config = copy.config.copy()

    def layer[
        S: Service
    ](deinit self, var inner: S) -> SessionService[Self.Store, S]:
        return SessionService[Self.Store, S](inner^, self.store, self.config)
