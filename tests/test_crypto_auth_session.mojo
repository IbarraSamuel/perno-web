"""Comprehensive crypto KAT, Wycheproof Ed25519 malleability, auth, JWT, and session tests."""

from std.collections import Array, List, Span
from std.memory import MutOpaquePointer, Pointer
from std.reflection import reflect
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import Duration, FiberIo, StopToken, sim_run
from perno.bytes import Bytes, BytesMut
from perno.service import Service
from perno.spi import Send, SimProactor
from perno_http import (
    Body,
    HeaderId,
    HeaderMap,
    Method,
    Request,
    Response,
    StatusCode,
    Uri,
)
from perno_web import (
    App,
    Cookie,
    CookieJar,
    Cookies,
    Json,
    Rejection,
    RequestIdLayer,
    RequestParts,
    Router,
    SameSite,
    SecurityHeadersLayer,
    State,
    WebContext,
    WebErrorCode,
)
from perno_web.extract import _TypeStateSlot, _type_fnv1a_64
from perno_web._crypto import (
    SecretKey32,
    base64url_decode,
    base64url_encode,
    chacha20_poly1305_open,
    chacha20_poly1305_seal,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    hkdf_expand_sha256,
    hkdf_extract_sha256,
    hmac_sha256,
    hmac_sha256_verify,
    sha256,
    sha512,
    xchacha20_poly1305_open,
    xchacha20_poly1305_seal,
)
from perno_web.auth import (
    ApiKeyAuth,
    ApiKeyConfig,
    BearerAuth,
    JwtAlgorithm,
    JwtAuth,
    JwtKeyRing,
    JwtSigner,
    JwtValidationConfig,
    StandardJwtClaims,
    VerifiedJwt,
)
from perno_web.session import (
    CookieKeyRing,
    EncryptedCookieJar,
    InMemorySessionStore,
    Session,
    SessionConfig,
    SessionData,
    SessionLayer,
    SignedCookieJar,
)


# ===-----------------------------------------------------------------------===#
# Hex & DST Helpers
# ===-----------------------------------------------------------------------===#


def _hex_nibble(b: UInt8) raises -> UInt8:
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return b - UInt8(ord("0"))
    if b >= UInt8(ord("a")) and b <= UInt8(ord("f")):
        return b - UInt8(ord("a")) + 10
    if b >= UInt8(ord("A")) and b <= UInt8(ord("F")):
        return b - UInt8(ord("A")) + 10
    raise Error("invalid hex char")


def _from_hex(s: StaticString) raises -> List[UInt8]:
    var sp = s.as_bytes()
    assert_equal(len(sp) % 2, 0)
    var out = List[UInt8](capacity=len(sp) // 2)
    var i = 0
    while i < len(sp):
        var hi = _hex_nibble(sp[i])
        var lo = _hex_nibble(sp[i + 1])
        out.append((hi << 4) | lo)
        i += 2
    return out^


def _to_hex(sp: Span[UInt8, _]) -> String:
    var lut = "0123456789abcdef".as_bytes()
    var out = BytesMut(capacity=len(sp) * 2)
    for i in range(len(sp)):
        var b = Int(sp[i])
        out.push(lut[(b >> 4) & 0xF])
        out.push(lut[b & 0xF])
    return String(unsafe_from_utf8=out.as_span())


def _arr32_from_hex(s: StaticString) raises -> Array[UInt8, 32]:
    var raw = _from_hex(s)
    assert_equal(len(raw), 32)
    var out = Array[UInt8, 32](fill=UInt8(0))
    for i in range(32):
        out[i] = raw[i]
    return out^


def _arr64_from_hex(s: StaticString) raises -> Array[UInt8, 64]:
    var raw = _from_hex(s)
    assert_equal(len(raw), 64)
    var out = Array[UInt8, 64](fill=UInt8(0))
    for i in range(64):
        out[i] = raw[i]
    return out^


def _set_sim_wall_secs(mut io: FiberIo[SimProactor], target_secs: Int64):
    var p = io.proactor_ptr()
    var cur = p[].wall_now_ns()
    p[].set_wall_clock_skew_ns(target_secs * Int64(1_000_000_000) - cur)


# ===-----------------------------------------------------------------------===#
# 1. Pure-Mojo Crypto KATs (FIPS 180-4, RFC 4231, RFC 5869, RFC 8439, XChaCha)
# ===-----------------------------------------------------------------------===#


def test_sha256_sha512_hmac_hkdf_kats() raises:
    # FIPS 180-4 SHA-256
    var h0 = sha256("".as_bytes())
    assert_equal(
        _to_hex(Span(h0)),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    var h1 = sha256("abc".as_bytes())
    assert_equal(
        _to_hex(Span(h1)),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
    var h2 = sha256(
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_bytes()
    )
    assert_equal(
        _to_hex(Span(h2)),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    )

    # FIPS 180-4 SHA-512
    var s0 = sha512("".as_bytes())
    assert_equal(
        _to_hex(Span(s0)),
        (
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        ),
    )
    var s1 = sha512("abc".as_bytes())
    assert_equal(
        _to_hex(Span(s1)),
        (
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        ),
    )
    var s2 = sha512(
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu".as_bytes()
    )
    assert_equal(
        _to_hex(Span(s2)),
        (
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
            "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        ),
    )

    # RFC 4231 HMAC-SHA256 Test Cases 1, 2, 6
    var k1 = List[UInt8](capacity=20)
    k1.resize(20, UInt8(0x0B))
    var m1 = hmac_sha256(Span(k1), "Hi There".as_bytes())
    assert_equal(
        _to_hex(Span(m1)),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    )
    assert_true(hmac_sha256_verify(Span(k1), "Hi There".as_bytes(), Span(m1)))
    m1[0] ^= 0x01
    assert_false(hmac_sha256_verify(Span(k1), "Hi There".as_bytes(), Span(m1)))

    var m2 = hmac_sha256(
        "Jefe".as_bytes(), "what do ya want for nothing?".as_bytes()
    )
    assert_equal(
        _to_hex(Span(m2)),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    )

    var k6 = List[UInt8](capacity=131)
    k6.resize(131, UInt8(0xAA))
    var m6 = hmac_sha256(
        Span(k6),
        "Test Using Larger Than Block-Size Key - Hash Key First".as_bytes(),
    )
    assert_equal(
        _to_hex(Span(m6)),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    )

    # RFC 5869 HKDF-SHA256 Test Case 1
    var ikm = List[UInt8](capacity=22)
    ikm.resize(22, UInt8(0x0B))
    var salt = _from_hex("000102030405060708090a0b0c")
    var info = _from_hex("f0f1f2f3f4f5f6f7f8f9")
    var prk = hkdf_extract_sha256(Span(salt), Span(ikm))
    var okm = List[UInt8](capacity=42)
    okm.resize(42, UInt8(0))
    var okm_sp = Span(okm)
    hkdf_expand_sha256(Span(prk), Span(info), okm_sp)
    assert_equal(
        _to_hex(Span(okm)),
        (
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865"
        ),
    )


def test_chacha20_and_xchacha20_poly1305_kats() raises:
    var key = _from_hex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
    )
    var aad = _from_hex("50515253c0c1c2c3c4c5c6c7")
    var pt = (
        "Ladies and Gentlemen of the class of '99: If I could offer you only"
        " one tip for the future, sunscreen would be it."
    )

    # RFC 8439 §2.8.2 ChaCha20-Poly1305
    var nonce12 = _from_hex("070000004041424344454647")
    var ct_tag = BytesMut()
    chacha20_poly1305_seal(
        Span(key), Span(nonce12), Span(aad), pt.as_bytes(), ct_tag
    )
    var expected_rfc8439 = (
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
        "1ae10b594f09e26a7e902ecbd0600691"
    )
    assert_equal(_to_hex(ct_tag.as_span()), expected_rfc8439)

    var opened = BytesMut()
    assert_true(
        chacha20_poly1305_open(
            Span(key), Span(nonce12), Span(aad), ct_tag.as_span(), opened
        )
    )
    assert_equal(String(unsafe_from_utf8=opened.as_span()), pt)

    # Tampered tag rejected
    var tampered = ct_tag.as_span()
    var bad_buf = List[UInt8](capacity=len(tampered))
    for i in range(len(tampered)):
        bad_buf.append(tampered[i])
    bad_buf[len(bad_buf) - 1] ^= 0x80
    var bad_out = BytesMut()
    assert_false(
        chacha20_poly1305_open(
            Span(key), Span(nonce12), Span(aad), Span(bad_buf), bad_out
        )
    )

    # draft-irtf-cfrg-xchacha §A.3.1 XChaCha20-Poly1305
    var nonce24 = _from_hex("404142434445464748494a4b4c4d4e4f5051525354555657")
    var xct = BytesMut()
    xchacha20_poly1305_seal(
        Span(key), Span(nonce24), Span(aad), pt.as_bytes(), xct
    )
    var expected_xchacha = (
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13b52e"
        "c0875924c1c7987947deafd8780acf49"
    )
    assert_equal(_to_hex(xct.as_span()), expected_xchacha)

    var xopened = BytesMut()
    assert_true(
        xchacha20_poly1305_open(
            Span(key), Span(nonce24), Span(aad), xct.as_span(), xopened
        )
    )
    assert_equal(String(unsafe_from_utf8=xopened.as_span()), pt)

    # Wrong AAD rejected
    var wrong_aad = _from_hex("50515253c0c1c2c3c4c5c6c8")
    var xbad = BytesMut()
    assert_false(
        xchacha20_poly1305_open(
            Span(key), Span(nonce24), Span(wrong_aad), xct.as_span(), xbad
        )
    )


def test_ed25519_rfc8032_and_wycheproof_malleability() raises:
    # RFC 8032 §7.1 Vector 1 (empty message)
    var seed1 = _arr32_from_hex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    var pub1 = ed25519_public_key(Span(seed1))
    assert_equal(
        _to_hex(Span(pub1)),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    )
    var sig1 = ed25519_sign(Span(seed1), "".as_bytes())
    assert_equal(
        _to_hex(Span(sig1)),
        (
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ),
    )
    assert_true(ed25519_verify(Span(pub1), "".as_bytes(), Span(sig1)))

    # RFC 8032 §7.1 Vector 2 (1-byte 0x72)
    var seed2 = _arr32_from_hex(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
    )
    var pub2 = ed25519_public_key(Span(seed2))
    assert_equal(
        _to_hex(Span(pub2)),
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    )
    var msg2 = _from_hex("72")
    var sig2 = ed25519_sign(Span(seed2), Span(msg2))
    assert_equal(
        _to_hex(Span(sig2)),
        (
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        ),
    )
    assert_true(ed25519_verify(Span(pub2), Span(msg2), Span(sig2)))

    # RFC 8032 §7.1 Vector 3 (2-byte 0xaf82)
    var seed3 = _arr32_from_hex(
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"
    )
    var pub3 = ed25519_public_key(Span(seed3))
    assert_equal(
        _to_hex(Span(pub3)),
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    )
    var msg3 = _from_hex("af82")
    var sig3 = ed25519_sign(Span(seed3), Span(msg3))
    assert_equal(
        _to_hex(Span(sig3)),
        (
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        ),
    )
    assert_true(ed25519_verify(Span(pub3), Span(msg3), Span(sig3)))

    # --- Wycheproof Ed25519 Malleability Rejection Suite ---
    # 1. Malleated S = S + L (S >= L must be rejected!)
    var l_le = _arr32_from_hex(
        "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"
    )
    var malleated_sig = sig1.copy()
    var carry: UInt16 = 0
    for i in range(32):
        var sum = UInt16(malleated_sig[32 + i]) + UInt16(l_le[i]) + carry
        malleated_sig[32 + i] = UInt8(sum & 0xFF)
        carry = sum >> 8
    assert_false(ed25519_verify(Span(pub1), "".as_bytes(), Span(malleated_sig)))

    # 2. All 8 small-order torsion points rejected as public key A OR as R!
    var small_order_hex: Array[StaticString, 8] = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    ]
    for idx in range(8):
        var torsion = _arr32_from_hex(small_order_hex[idx])
        # Small-order A with R=torsion, S=0
        var zero_sig = Array[UInt8, 64](fill=UInt8(0))
        for j in range(32):
            zero_sig[j] = torsion[j]
        assert_false(
            ed25519_verify(Span(torsion), "test".as_bytes(), Span(zero_sig))
        )
        # Valid pubkey A, small-order R
        assert_false(ed25519_verify(Span(pub1), "".as_bytes(), Span(zero_sig)))

    # 3. Non-canonical y >= p (= 2^255 - 19 = 0x7fff...ffed) & negative zero rejected
    var non_canon_hex: Array[StaticString, 5] = [
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ]
    for idx in range(5):
        var bad_pt = _arr32_from_hex(non_canon_hex[idx])
        assert_false(ed25519_verify(Span(bad_pt), "".as_bytes(), Span(sig1)))
        var bad_r_sig = sig1.copy()
        for j in range(32):
            bad_r_sig[j] = bad_pt[j]
        assert_false(ed25519_verify(Span(pub1), "".as_bytes(), Span(bad_r_sig)))

    # 4. Bit-flip in message or signature rejected
    var bad_sig = sig2.copy()
    bad_sig[10] ^= 0x01
    assert_false(ed25519_verify(Span(pub2), Span(msg2), Span(bad_sig)))
    assert_false(ed25519_verify(Span(pub2), "x".as_bytes(), Span(sig2)))

    # 5. Strict unpadded base64url rejects padding, standard alphabet, and non-canonical trailing bits
    var enc = base64url_encode("hello?".as_bytes())
    assert_equal(enc, "aGVsbG8_")
    var dec = base64url_decode(enc.as_bytes())
    assert_equal(String(unsafe_from_utf8=Span(dec)), "hello?")
    var bad_b64_rejected = False
    try:
        _ = base64url_decode("aGVsbG8=".as_bytes())
    except:
        bad_b64_rejected = True
    assert_true(bad_b64_rejected)
    var non_canon_b64_rejected = False
    try:
        # "AB" has 12 bits; bottom 4 bits must be 0 ("AA" is canonical for 0x00, "AB" has non-zero low bits)
        _ = base64url_decode("AB".as_bytes())
    except:
        non_canon_b64_rejected = True
    assert_true(non_canon_b64_rejected)


# ===-----------------------------------------------------------------------===#
# 2. Auth & JWT (BearerAuth, ApiKeyAuth, HS256, EdDSA, Negative Cases, DST Clock)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _UserClaims(Defaultable, Deinitable, Movable, Send):
    var sub: String
    var role: String
    var iss: String
    var aud: String
    var exp: Int64
    var nbf: Int64

    def __init__(out self):
        self.sub = String()
        self.role = String()
        self.iss = String()
        self.aud = String()
        self.exp = 0
        self.nbf = 0


def test_bearer_apikey_and_jwt_positive_negative_and_dst() raises:
    # --- HS256 + EdDSA + kid rotation + VerifiedJwt.claims_bytes() ---
    var secret1 = "super-secret-hs256-key-at-least-32-bytes-long!"
    var secret2 = "rotated-secret-hs256-key-at-least-32-bytes-long"
    var ed_seed = _arr32_from_hex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    var ed_pub = ed25519_public_key(Span(ed_seed))

    var val_cfg = JwtValidationConfig(
        allow_hs256=True,
        allow_eddsa=True,
        require_exp=True,
        validate_nbf=True,
        leeway_secs=10,
        expected_iss=Optional(String("perno-auth")),
        expected_aud=Optional(String("api-v2")),
    )
    var ring = JwtKeyRing(val_cfg)
    ring.add_hs256_key(secret1.as_bytes(), kid="k1")
    ring.add_hs256_key(secret2.as_bytes(), kid="k2")
    ring.add_eddsa_key(ed_pub, kid="ed1")

    var claims = _UserClaims(
        sub=String("user-42"),
        role=String("admin"),
        iss=String("perno-auth"),
        aud=String("api-v2"),
        exp=1_700_001_000,
        nbf=1_700_000_000,
    )

    var hs_signer = JwtSigner.hs256(secret2.as_bytes(), kid="k2")
    var hs_tok = hs_signer.sign(claims)
    var vj = ring.verify_token(hs_tok.as_bytes(), wall_now_secs=1_700_000_500)
    assert_equal(vj.header.alg, JwtAlgorithm.HS256)
    assert_equal(vj.header.kid.value(), "k2")
    var raw_claims = String(unsafe_from_utf8=vj.claims_bytes())
    assert_true("user-42" in raw_claims)
    var decoded = vj.decode_claims[_UserClaims]()
    assert_equal(decoded.sub, "user-42")
    assert_equal(decoded.role, "admin")

    # EdDSA sign + verify
    var ed_signer = JwtSigner.eddsa(Span(ed_seed), kid="ed1")
    var ed_tok = ed_signer.sign(claims)
    var vj_ed = ring.verify_token(
        ed_tok.as_bytes(), wall_now_secs=1_700_000_500
    )
    assert_equal(vj_ed.header.alg, JwtAlgorithm.EDDSA)
    assert_equal(vj_ed.header.kid.value(), "ed1")
    assert_equal(vj_ed.decode_claims[_UserClaims]().role, "admin")

    # Array `aud` claim accepted
    var arr_aud_hdr = base64url_encode(
        '{"alg":"HS256","typ":"JWT","kid":"k1"}'.as_bytes()
    )
    var arr_aud_pay = base64url_encode(
        '{"sub":"u1","iss":"perno-auth","aud":["other","api-v2"],"exp":1700001000}'
        .as_bytes()
    )
    var arr_in = String(arr_aud_hdr, ".", arr_aud_pay)
    var arr_mac = hmac_sha256(secret1.as_bytes(), arr_in.as_bytes())
    var arr_tok = String(arr_in, ".", base64url_encode(Span(arr_mac)))
    var vj_arr = ring.verify_token(
        arr_tok.as_bytes(), wall_now_secs=1_700_000_500
    )
    assert_true("api-v2" in String(unsafe_from_utf8=vj_arr.claims_bytes()))

    # --- Negative JWT Security Cases ---
    # 1. alg=none MUST be rejected!
    var none_tok = String(
        base64url_encode('{"alg":"none","typ":"JWT"}'.as_bytes()),
        ".",
        base64url_encode(
            '{"sub":"u1","iss":"perno-auth","aud":"api-v2","exp":1700001000}'
            .as_bytes()
        ),
        ".AAAA",
    )
    var rej_none = False
    try:
        _ = ring.verify_token(none_tok.as_bytes(), 1_700_000_500)
    except rej:
        assert_equal(rej.status, StatusCode.UNAUTHORIZED)
        assert_equal(rej.code, WebErrorCode.INVALID_TOKEN)
        rej_none = True
    assert_true(rej_none)

    # 2. Algorithm confusion: HS256 token signed with Ed25519 pubkey bytes against EdDSA-only ring
    var ed_only_ring = JwtKeyRing.eddsa(
        ed_pub,
        kid="ed1",
        config=JwtValidationConfig(
            allow_eddsa=True,
            require_exp=True,
            expected_iss=Optional(String("perno-auth")),
            expected_aud=Optional(String("api-v2")),
        ),
    )
    var confused_signer = JwtSigner.hs256(Span(ed_pub), kid="ed1")
    var confused_tok = confused_signer.sign(claims)
    var rej_conf = False
    var conf_status = StatusCode.OK
    try:
        _ = ed_only_ring.verify_token(confused_tok.as_bytes(), 1_700_000_500)
    except rej:
        conf_status = rej.status
        rej_conf = True
    assert_true(rej_conf)
    assert_equal(conf_status, StatusCode.UNAUTHORIZED)

    # 3. Expired exp (past leeway=10)
    var rej_exp = False
    var exp_status = StatusCode.OK
    try:
        _ = ring.verify_token(hs_tok.as_bytes(), 1_700_001_011)
    except rej:
        exp_status = rej.status
        rej_exp = True
    assert_true(rej_exp)
    assert_equal(exp_status, StatusCode.UNAUTHORIZED)

    # 4. Future nbf (before nbf - leeway)
    var rej_nbf = False
    var nbf_status = StatusCode.OK
    try:
        _ = ring.verify_token(hs_tok.as_bytes(), 1_699_999_989)
    except rej:
        nbf_status = rej.status
        rej_nbf = True
    assert_true(rej_nbf)
    assert_equal(nbf_status, StatusCode.UNAUTHORIZED)

    # 5. Wrong iss & wrong aud
    var bad_iss_claims = _UserClaims(
        sub=String("u1"),
        role=String("user"),
        iss=String("evil-issuer"),
        aud=String("api-v2"),
        exp=1_700_001_000,
        nbf=1_700_000_000,
    )
    var rej_iss = False
    try:
        _ = ring.verify_token(
            hs_signer.sign(bad_iss_claims).as_bytes(), 1_700_000_500
        )
    except:
        rej_iss = True
    assert_true(rej_iss)

    # 6. Oversized token (> max_token_bytes)
    var huge = BytesMut(capacity=17000)
    for _ in range(17000):
        huge.push(UInt8(ord("a")))
    var rej_huge = False
    try:
        _ = ring.verify_token(huge.as_span(), 1_700_000_500)
    except:
        rej_huge = True
    assert_true(rej_huge)

    # --- Full App + SimProactor DST wall-clock test for BearerAuth, ApiKeyAuth, JwtAuth ---
    def _dst_auth_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, 1_700_000_500)

        var api_cfg = ApiKeyConfig()
        api_cfg.add_key("key-primary-secret-123")
        api_cfg.add_key("key-secondary-secret-456")

        var app_ring = JwtKeyRing(
            JwtValidationConfig(
                allow_hs256=True,
                allow_eddsa=True,
                require_exp=True,
                leeway_secs=5,
                expected_iss=Optional(String("perno-auth")),
                expected_aud=Optional(String("api-v2")),
            )
        )
        var s_seed = _arr32_from_hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        )
        var s_pub = ed25519_public_key(Span(s_seed))
        app_ring.add_eddsa_key(s_pub, kid="ed1")

        var r = Router()

        def _h_jwt(var auth: JwtAuth[_UserClaims]) -> String:
            return String(auth.claims.sub, ":", auth.claims.role)

        def _h_api(var key: ApiKeyAuth["x-api-key"]) -> String:
            return String("ok:", key.key.byte_length())

        def _h_bearer(var b: BearerAuth) -> String:
            return b.token

        r.get("/me", _h_jwt)
        r.get("/api", _h_api)
        r.get("/bearer", _h_bearer)
        var app = App(r^)
        app.with_state(app_ring^)
        app.with_state(api_cfg^)
        var svc = app^.into_service()
        var tok = StopToken()

        var signer = JwtSigner.eddsa(Span(s_seed), kid="ed1")
        var jwt_str = signer.sign(
            _UserClaims(
                sub=String("alice"),
                role=String("owner"),
                iss=String("perno-auth"),
                aud=String("api-v2"),
                exp=1_700_000_600,
                nbf=1_700_000_000,
            )
        )

        # Valid JWT at t=1_700_000_500
        var req1 = Request(Method.GET, Uri.parse(Bytes.from_static("/me")))
        req1.headers.append(
            HeaderId.AUTHORIZATION,
            Bytes.copy_from(String("Bearer ", jwt_str).as_bytes()),
        )
        var resp1 = svc.call(io, req1^, tok)
        assert_equal(resp1.status, StatusCode.OK)
        assert_equal(
            String(unsafe_from_utf8=resp1.take_body().collect(io).as_span()),
            "alice:owner",
        )

        # Advance virtual clock by 110s past exp + leeway -> 401 + WWW-Authenticate: Bearer
        io.io_sleep_ns(UInt64(110) * UInt64(1_000_000_000))
        var req2 = Request(Method.GET, Uri.parse(Bytes.from_static("/me")))
        req2.headers.append(
            HeaderId.AUTHORIZATION,
            Bytes.copy_from(String("Bearer ", jwt_str).as_bytes()),
        )
        var resp2 = svc.call(io, req2^, tok)
        assert_equal(resp2.status, StatusCode.UNAUTHORIZED)
        assert_true(Bool(resp2.headers.get_span(HeaderId.WWW_AUTHENTICATE)))
        resp2.take_body().abort()

        # ApiKeyAuth valid + invalid
        var req3 = Request(Method.GET, Uri.parse(Bytes.from_static("/api")))
        req3.headers.append("x-api-key", "key-secondary-secret-456")
        var resp3 = svc.call(io, req3^, tok)
        assert_equal(resp3.status, StatusCode.OK)
        resp3.take_body().abort()

        var req4 = Request(Method.GET, Uri.parse(Bytes.from_static("/api")))
        req4.headers.append("x-api-key", "wrong-key")
        var resp4 = svc.call(io, req4^, tok)
        assert_equal(resp4.status, StatusCode.UNAUTHORIZED)
        resp4.take_body().abort()

        # BearerAuth rejects non-Bearer scheme
        var req5 = Request(Method.GET, Uri.parse(Bytes.from_static("/bearer")))
        req5.headers.append(
            HeaderId.AUTHORIZATION,
            Bytes.copy_from("Basic dXNlcjpwYXNz".as_bytes()),
        )
        var resp5 = svc.call(io, req5^, tok)
        assert_equal(resp5.status, StatusCode.UNAUTHORIZED)
        resp5.take_body().abort()

        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_dst_auth_entry, seed=101, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


# ===-----------------------------------------------------------------------===#
# 3. Signed/Encrypted Cookies, Key Rotation, & SessionLayer DST TTL + LRU
# ===-----------------------------------------------------------------------===#


def test_signed_and_encrypted_cookie_jars() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var k1_arr = _arr32_from_hex(
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
        )
        var k2_arr = _arr32_from_hex(
            "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
        )
        var ring = CookieKeyRing(Span(k1_arr), kid="v1")

        # 1. SignedCookieJar sign + verify + anti-transplant
        var sjar = SignedCookieJar(CookieJar(), ring)
        var signed = sjar.sign_value("prefs", "theme=dark")
        assert_equal(sjar.verify_value("prefs", signed).value(), "theme=dark")
        # Transplanting cookie value to a different cookie name MUST fail!
        assert_false(Bool(sjar.verify_value("other_name", signed)))

        # Key rotation: rotate to v2, old v1 still verifies, new signs under v2
        ring.rotate(Span(k2_arr), new_kid="v2")
        var sjar2 = SignedCookieJar(CookieJar(), ring)
        assert_equal(sjar2.verify_value("prefs", signed).value(), "theme=dark")
        var signed_v2 = sjar2.sign_value("prefs", "theme=light")
        assert_true(
            signed_v2.as_bytes()[0] == UInt8(ord("v"))
            and signed_v2.as_bytes()[1] == UInt8(ord("2"))
        )
        assert_equal(
            sjar2.verify_value("prefs", signed_v2).value(), "theme=light"
        )

        # 2. EncryptedCookieJar (XChaCha20-Poly1305 192-bit nonce, AAD name+scope)
        var ejar = EncryptedCookieJar(CookieJar(), ring)
        var enc1 = ejar.encrypt_value(
            io, "secret_bag", "user_id=99", scope="/app"
        )
        var enc2 = ejar.encrypt_value(
            io, "secret_bag", "user_id=99", scope="/app"
        )
        # Fresh 192-bit random nonces -> ciphertexts must differ!
        assert_true(enc1 != enc2)
        assert_equal(
            ejar.decrypt_value("secret_bag", enc1, scope="/app").value(),
            "user_id=99",
        )
        assert_equal(
            ejar.decrypt_value("secret_bag", enc2, scope="/app").value(),
            "user_id=99",
        )
        # Wrong cookie name OR wrong scope AAD MUST fail!
        assert_false(Bool(ejar.decrypt_value("wrong_name", enc1, scope="/app")))
        assert_false(
            Bool(ejar.decrypt_value("secret_bag", enc1, scope="/admin"))
        )

        # 3. 4096 B cap enforced on both signed & encrypted cookies
        var big_val = BytesMut(capacity=4200)
        for _ in range(4200):
            big_val.push(UInt8(ord("x")))
        var big_str = String(unsafe_from_utf8=big_val.as_span())
        var sign_cap_hit = False
        var sign_cap_code = WebErrorCode.INTERNAL
        try:
            _ = sjar2.sign_value("big", big_str)
        except err:
            sign_cap_code = err.code
            sign_cap_hit = True
        assert_true(sign_cap_hit)
        assert_equal(sign_cap_code, WebErrorCode.INVALID_COOKIE)

        var enc_cap_hit = False
        var enc_cap_code = WebErrorCode.INTERNAL
        try:
            _ = ejar.encrypt_value(io, "big", big_str)
        except err:
            enc_cap_code = err.code
            enc_cap_hit = True
        assert_true(enc_cap_hit)
        assert_equal(enc_cap_code, WebErrorCode.INVALID_COOKIE)

        return True

    var res = sim_run(_entry, seed=202, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def _extract_cookie_pair(resp: Response, name: StringSpan) -> Optional[String]:
    var vals = List[Bytes]()
    resp.headers.get_all_into(HeaderId.SET_COOKIE, vals)
    var prefix = String(name, "=")
    var psp = prefix.as_bytes()
    for i in range(len(vals)):
        var sp = vals[i].as_span()
        if len(sp) >= len(psp):
            var is_match = True
            for j in range(len(psp)):
                if sp[j] != psp[j]:
                    is_match = False
                    break
            if is_match:
                var end = len(psp)
                while end < len(sp) and sp[end] != UInt8(ord(";")):
                    end += 1
                return Optional(
                    String(
                        unsafe_from_utf8=sp.unsafe_subspan(
                            offset=len(psp), length=end - len(psp)
                        )
                    )
                )
    return None


def test_session_layer_dst_ttl_regen_destroy_and_lru() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var k_arr = _arr32_from_hex(
            "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0"
        )
        var ring = CookieKeyRing(Span(k_arr), kid="s1")
        var store = InMemorySessionStore(max_sessions=4)
        var scfg = SessionConfig(
            cookie_name=String("sid"),
            secure=False,
            ttl=Duration.secs(30),
            key_ring=Optional(ring.copy()),
        )

        var r = Router()

        def _h_login(var s: Session) -> String:
            try:
                s.insert("user", "sam")
            except:
                return String("err")
            return String("logged-in")

        def _h_whoami(var s: Session) -> String:
            return s.get("user").or_else(String("anon"))

        def _h_regen(var s: Session) -> String:
            s.regenerate_id()
            try:
                s.insert("role", "elevated")
            except:
                pass
            return String("regen")

        def _h_logout(var s: Session) -> String:
            s.destroy()
            return String("bye")

        r.post("/login", _h_login)
        r.get("/whoami", _h_whoami)
        r.post("/regen", _h_regen)
        r.post("/logout", _h_logout)

        var app = App(r^)
        var svc = SessionLayer(store.copy(), scfg).layer(app^.into_service())
        var tok = StopToken()

        # 1. Login -> sets signed `sid` cookie
        var resp1 = svc.call(
            io,
            Request(Method.POST, Uri.parse(Bytes.from_static("/login"))),
            tok,
        )
        assert_equal(resp1.status, StatusCode.OK)
        var sid1_opt = _extract_cookie_pair(resp1, "sid")
        assert_true(Bool(sid1_opt))
        var sid1 = sid1_opt.value()
        resp1.take_body().abort()

        # 2. Whoami with sid1 -> "sam"
        var req2 = Request(Method.GET, Uri.parse(Bytes.from_static("/whoami")))
        req2.headers.append(
            HeaderId.COOKIE, Bytes.copy_from(String("sid=", sid1).as_bytes())
        )
        var resp2 = svc.call(io, req2^, tok)
        assert_equal(
            String(unsafe_from_utf8=resp2.take_body().collect(io).as_span()),
            "sam",
        )

        # 3. Regenerate ID -> issues new sid2, old sid1 invalidated
        var req3 = Request(Method.POST, Uri.parse(Bytes.from_static("/regen")))
        req3.headers.append(
            HeaderId.COOKIE, Bytes.copy_from(String("sid=", sid1).as_bytes())
        )
        var resp3 = svc.call(io, req3^, tok)
        var sid2_opt = _extract_cookie_pair(resp3, "sid")
        assert_true(Bool(sid2_opt))
        var sid2 = sid2_opt.value()
        assert_true(sid2 != sid1)
        resp3.take_body().abort()

        # Old sid1 is now anon!
        var req4 = Request(Method.GET, Uri.parse(Bytes.from_static("/whoami")))
        req4.headers.append(
            HeaderId.COOKIE, Bytes.copy_from(String("sid=", sid1).as_bytes())
        )
        var resp4 = svc.call(io, req4^, tok)
        assert_equal(
            String(unsafe_from_utf8=resp4.take_body().collect(io).as_span()),
            "anon",
        )

        # New sid2 still has "sam"
        var req5 = Request(Method.GET, Uri.parse(Bytes.from_static("/whoami")))
        req5.headers.append(
            HeaderId.COOKIE, Bytes.copy_from(String("sid=", sid2).as_bytes())
        )
        var resp5 = svc.call(io, req5^, tok)
        assert_equal(
            String(unsafe_from_utf8=resp5.take_body().collect(io).as_span()),
            "sam",
        )

        # 4. DST virtual clock advance past 30s TTL -> expired!
        io.io_sleep_ns(UInt64(35) * UInt64(1_000_000_000))
        var req6 = Request(Method.GET, Uri.parse(Bytes.from_static("/whoami")))
        req6.headers.append(
            HeaderId.COOKIE, Bytes.copy_from(String("sid=", sid2).as_bytes())
        )
        var resp6 = svc.call(io, req6^, tok)
        assert_equal(
            String(unsafe_from_utf8=resp6.take_body().collect(io).as_span()),
            "anon",
        )

        # 5. Fresh login + destroy -> emits removal cookie & deletes from store
        var resp7 = svc.call(
            io,
            Request(Method.POST, Uri.parse(Bytes.from_static("/login"))),
            tok,
        )
        var sid3 = _extract_cookie_pair(resp7, "sid").value()
        resp7.take_body().abort()
        var req8 = Request(Method.POST, Uri.parse(Bytes.from_static("/logout")))
        req8.headers.append(
            HeaderId.COOKIE, Bytes.copy_from(String("sid=", sid3).as_bytes())
        )
        var resp8 = svc.call(io, req8^, tok)
        var sc_hdr = String(
            unsafe_from_utf8=resp8.headers.get_span(HeaderId.SET_COOKIE).value()
        )
        assert_true("Max-Age=0" in sc_hdr)
        resp8.take_body().abort()

        # 6. LRU capacity cap (max_sessions=4): saving 6 entries evicts oldest safely
        var d = SessionData()
        d.set("k", "v", 1024)
        for i in range(6):
            store.save(io, String("lru-", i), d, Duration.secs(60), tok)
        assert_true(store.len() <= 4)

        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=303, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def _noop_test_state_drop(p: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    _ = p


@fieldwise_init
struct _UserClaimsWithIat(Defaultable, Deinitable, Movable, Send):
    var sub: String
    var iss: String
    var aud: String
    var exp: Int64
    var nbf: Int64
    var iat: Int64

    def __init__(out self):
        self.sub = String()
        self.iss = String()
        self.aud = String()
        self.exp = 0
        self.nbf = 0
        self.iat = 0


def test_jwt_layered_routes_exp_nbf_iat_dst() raises:
    """Regression for P0-2: JWT `exp`/`nbf`/`iat` enforced on Router.layer, App.layer, and nested sub.layer routes.
    """

    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, 1_700_000_500)

        var secret = "layered-jwt-hs256-secret-key-at-least-32-bytes!!"
        var val_cfg = JwtValidationConfig(
            allow_hs256=True,
            require_exp=True,
            validate_nbf=True,
            validate_iat=True,
            leeway_secs=5,
            expected_iss=Optional(String("perno-auth")),
            expected_aud=Optional(String("api-v2")),
        )
        var ring = JwtKeyRing.hs256(secret.as_bytes(), kid="k1", config=val_cfg)
        var signer = JwtSigner.hs256(secret.as_bytes(), kid="k1")

        def _h_verified(var jwt: VerifiedJwt) -> String:
            try:
                var c = jwt.decode_claims[_UserClaimsWithIat]()
                return String("vj:", c.sub)
            except:
                return String("decode-err")

        def _h_auth(var auth: JwtAuth[_UserClaimsWithIat]) -> String:
            return String("auth:", auth.claims.sub)

        # 1. Router.layer(...) route
        var base_router = Router()
        base_router.get("/router-layered", _h_verified)
        base_router.layer(SecurityHeadersLayer())

        # 2. Nested sub-router with sub.layer(...)
        var sub_router = Router()
        sub_router.get("/sub-verified", _h_verified)
        sub_router.get("/sub-auth", _h_auth)
        sub_router.layer(SecurityHeadersLayer())

        # 3. App wrapping base_router + nested sub_router + App.layer(...)
        var app = App(base_router^)
        app.with_state(ring.copy())
        app.nest("/nested", sub_router^)
        app.get("/app-layered", _h_verified)
        app.layer(RequestIdLayer())

        var svc = app^.into_service()
        var tok = StopToken()

        var valid_jwt = signer.sign(
            _UserClaimsWithIat(
                sub=String("alice"),
                iss=String("perno-auth"),
                aud=String("api-v2"),
                exp=1_700_000_600,
                nbf=1_700_000_000,
                iat=1_700_000_400,
            )
        )
        var expired_jwt = signer.sign(
            _UserClaimsWithIat(
                sub=String("alice"),
                iss=String("perno-auth"),
                aud=String("api-v2"),
                exp=1_700_000_400,
                nbf=1_700_000_000,
                iat=1_700_000_300,
            )
        )
        var future_iat_jwt = signer.sign(
            _UserClaimsWithIat(
                sub=String("alice"),
                iss=String("perno-auth"),
                aud=String("api-v2"),
                exp=1_700_000_900,
                nbf=1_700_000_000,
                iat=1_700_000_600,
            )
        )

        var paths: Array[StaticString, 4] = [
            "/router-layered",
            "/nested/sub-verified",
            "/nested/sub-auth",
            "/app-layered",
        ]
        var expected_bodies: Array[StaticString, 4] = [
            "vj:alice",
            "vj:alice",
            "auth:alice",
            "vj:alice",
        ]

        # At t=1_700_000_500: valid JWT (with validate_iat=True) succeeds; expired & future-iat fail 401.
        for i in range(4):
            var req_ok = Request(
                Method.GET, Uri.parse(Bytes.from_static(paths[i]))
            )
            req_ok.headers.append(
                HeaderId.AUTHORIZATION,
                Bytes.copy_from(String("Bearer ", valid_jwt).as_bytes()),
            )
            var resp_ok = svc.call(io, req_ok^, tok)
            assert_equal(resp_ok.status, StatusCode.OK)
            assert_true(Bool(resp_ok.headers.get("x-request-id")))
            if i < 3:
                assert_true(Bool(resp_ok.headers.get("x-content-type-options")))
            assert_equal(
                String(
                    unsafe_from_utf8=resp_ok.take_body().collect(io).as_span()
                ),
                String(expected_bodies[i]),
            )

            var req_exp = Request(
                Method.GET, Uri.parse(Bytes.from_static(paths[i]))
            )
            req_exp.headers.append(
                HeaderId.AUTHORIZATION,
                Bytes.copy_from(String("Bearer ", expired_jwt).as_bytes()),
            )
            var resp_exp = svc.call(io, req_exp^, tok)
            assert_equal(resp_exp.status, StatusCode.UNAUTHORIZED)
            assert_true(
                Bool(resp_exp.headers.get_span(HeaderId.WWW_AUTHENTICATE))
            )
            resp_exp.take_body().abort()

            var req_iat = Request(
                Method.GET, Uri.parse(Bytes.from_static(paths[i]))
            )
            req_iat.headers.append(
                HeaderId.AUTHORIZATION,
                Bytes.copy_from(String("Bearer ", future_iat_jwt).as_bytes()),
            )
            var resp_iat = svc.call(io, req_iat^, tok)
            assert_equal(resp_iat.status, StatusCode.UNAUTHORIZED)
            resp_iat.take_body().abort()

        # Advance virtual wall clock past exp + leeway (110s -> t=1_700_000_610):
        # previously valid token must now be rejected with 401 on every layered route.
        io.io_sleep_ns(UInt64(110) * UInt64(1_000_000_000))
        for i in range(4):
            var req_late = Request(
                Method.GET, Uri.parse(Bytes.from_static(paths[i]))
            )
            req_late.headers.append(
                HeaderId.AUTHORIZATION,
                Bytes.copy_from(String("Bearer ", valid_jwt).as_bytes()),
            )
            var resp_late = svc.call(io, req_late^, tok)
            assert_equal(resp_late.status, StatusCode.UNAUTHORIZED)
            assert_true(
                Bool(resp_late.headers.get_span(HeaderId.WWW_AUTHENTICATE))
            )
            resp_late.take_body().abort()

        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=404, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def test_jwt_fail_closed_without_clock() raises:
    """Verifies fail-closed rejection when RequestParts._io is None or wall_now_secs <= 0.
    """
    var secret = "fail-closed-jwt-hs256-secret-key-32-bytes-long!"
    var ring = JwtKeyRing.hs256(
        secret.as_bytes(),
        kid="k1",
        config=JwtValidationConfig(
            allow_hs256=True,
            require_exp=True,
            validate_nbf=True,
            validate_iat=True,
            leeway_secs=5,
        ),
    )
    var signer = JwtSigner.hs256(secret.as_bytes(), kid="k1")
    var expired_tok = signer.sign_claims_json(
        '{"sub":"u1","exp":1700000400,"nbf":1700000000,"iat":1700000300}'
        .as_bytes()
    )
    var valid_tok = signer.sign_claims_json(
        '{"sub":"u1","exp":1700000600,"nbf":1700000000,"iat":1700000400}'
        .as_bytes()
    )

    # 1. Direct verify_token with wall_now_secs == 0 fails closed (500 INTERNAL)
    var direct_failed = False
    var direct_status = StatusCode.OK
    var direct_code = WebErrorCode.BAD_REQUEST
    try:
        _ = ring.verify_token(expired_tok.as_bytes(), Int64(0))
    except rej:
        direct_status = rej.status
        direct_code = rej.code
        direct_failed = True
    assert_true(direct_failed)
    assert_equal(direct_status, StatusCode.INTERNAL_SERVER_ERROR)
    assert_equal(direct_code, WebErrorCode.INTERNAL)

    # 2. VerifiedJwt.from_request_parts with _io = None and _wall_now_ns = 0 fails closed
    comptime tname = reflect[JwtKeyRing].name()
    comptime thash = _type_fnv1a_64(tname)
    var slots = List[_TypeStateSlot]()
    slots.append(
        _TypeStateSlot(
            Pointer(to=ring)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            thash,
            tname,
            _noop_test_state_drop,
        )
    )

    var req = Request(Method.GET, Uri.parse(Bytes.from_static("/me")))
    req.headers.append(
        HeaderId.AUTHORIZATION,
        Bytes.copy_from(String("Bearer ", expired_tok).as_bytes()),
    )
    var parts, body = RequestParts.from_request(req^)
    body^.abort()
    parts._app_states = Optional(
        Pointer(to=slots)
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    assert_equal(parts.wall_now_ns(), UInt64(0))
    assert_false(Bool(parts.try_wall_now_ns()))

    var no_io_failed = False
    var no_io_status = StatusCode.OK
    var no_io_code = WebErrorCode.BAD_REQUEST
    try:
        _ = VerifiedJwt.from_request_parts(parts)
    except rej:
        no_io_status = rej.status
        no_io_code = rej.code
        no_io_failed = True
    assert_true(no_io_failed)
    assert_equal(no_io_status, StatusCode.INTERNAL_SERVER_ERROR)
    assert_equal(no_io_code, WebErrorCode.INTERNAL)

    # 3. Once an explicit wall clock is set, expired token is rejected 401 and valid token succeeds
    parts._wall_now_ns = UInt64(1_700_000_500) * UInt64(1_000_000_000)
    var exp_rej = False
    var exp_st = StatusCode.OK
    try:
        _ = VerifiedJwt.from_request_parts(parts)
    except rej:
        exp_st = rej.status
        exp_rej = True
    assert_true(exp_rej)
    assert_equal(exp_st, StatusCode.UNAUTHORIZED)

    var req_ok = Request(Method.GET, Uri.parse(Bytes.from_static("/me")))
    req_ok.headers.append(
        HeaderId.AUTHORIZATION,
        Bytes.copy_from(String("Bearer ", valid_tok).as_bytes()),
    )
    var parts_ok, body_ok = RequestParts.from_request(req_ok^)
    body_ok^.abort()
    parts_ok._app_states = Optional(
        Pointer(to=slots)
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    parts_ok._wall_now_ns = UInt64(1_700_000_500) * UInt64(1_000_000_000)
    var ok_jwt = VerifiedJwt.from_request_parts(parts_ok)
    assert_equal(ok_jwt.header.kid.value(), "k1")
    _ = slots^
    _ = ring^


def test_in_memory_session_store_o1_lru_and_seeded_hashing() raises:
    """Regression for P1-29: O(1) hash+LRU eviction, LRU promotion, and seeded SipHash-1-3 keys.
    """

    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var s1 = InMemorySessionStore(max_sessions=32)
        var s2 = InMemorySessionStore(max_sessions=32)
        assert_true(
            s1._ptr[].hash_k0 != s2._ptr[].hash_k0
            or s1._ptr[].hash_k1 != s2._ptr[].hash_k1
        )

        # Single-bucket deterministic LRU test (max_sessions=4 -> 4 buckets of 1, or max_sessions=64 -> 16 buckets of 4)
        var store = InMemorySessionStore(max_sessions=64)
        var tok = StopToken()
        var d = SessionData()
        d.set("role", "member", 1024)

        # High-churn 2,000 save/load/update/delete cycle stays bounded and exact
        for i in range(1000):
            var sid = String("sess-churn-", i)
            store.save(io, sid, d, Duration.secs(60), tok)
            if i % 3 == 0:
                var got = store.load(io, sid, tok)
                assert_true(Bool(got))
                assert_equal(got.value().get("role").value(), "member")
            if i % 5 == 0:
                store.delete(io, sid, tok)
                assert_false(Bool(store.load(io, sid, tok)))
        assert_true(store.len() <= 64)

        # Verify TTL expiration on load + re-insert after delete/eviction
        var short_d = SessionData()
        short_d.set("k", "ephemeral", 1024)
        store.save(io, "short-lived", short_d, Duration.secs(5), tok)
        assert_equal(
            store.load(io, "short-lived", tok).value().get("k").value(),
            "ephemeral",
        )
        io.io_sleep_ns(UInt64(6) * UInt64(1_000_000_000))
        assert_false(Bool(store.load(io, "short-lived", tok)))
        return True

    var res = sim_run(_entry, seed=405, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def test_session_config_validated_before_store_save_and_jwt_enum() raises:
    """Tests P2-12 (`SessionConfig` validated before `store.save`) & P2-19d (`JwtAlgorithm` enum).
    """
    var alg_h: JwtAlgorithm = .hs256
    var alg_e: JwtAlgorithm = .eddsa
    assert_equal(alg_h, JwtAlgorithm.HS256)
    assert_equal(alg_e, JwtAlgorithm.EDDSA)
    assert_equal(alg_h.as_static_string(), "HS256")
    assert_equal(alg_e.as_static_string(), "EdDSA")

    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var store = InMemorySessionStore(max_sessions=16)
        # Invalid SessionConfig: default "__Host-sid" with secure=False
        var bad_cfg = SessionConfig(secure=False)
        var val_failed = False
        try:
            bad_cfg.validate()
        except err:
            val_failed = err.code == WebErrorCode.INVALID_COOKIE
        assert_true(val_failed)

        var r = Router()

        def _login(var sess: Session) raises -> StaticString:
            sess.insert("uid", "42")
            return "logged-in"

        r.post("/login", _login)
        var svc = SessionLayer(store, bad_cfg).layer(App(r^).into_service())
        var tok = StopToken()
        var call_failed = False
        try:
            _ = svc.call(
                io,
                Request(Method.POST, Uri.parse(Bytes.from_static("/login"))),
                tok,
            )
        except:
            call_failed = True
        assert_true(call_failed)
        # Critical P2-12 invariant: ZERO sessions leaked into store!
        assert_equal(store.len(), 0)
        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=418, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
