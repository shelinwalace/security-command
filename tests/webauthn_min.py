"""Minimal WebAuthn (passkey) verification, Python standard library only.

Used by the host runner, which must not depend on extra packages. Verification only: no private keys
live here, so the pure-Python maths has no secret to leak through timing.
Supports ES256 (Apple / Android / most passkeys) and RS256 (Windows Hello).
"""
import base64, hashlib, json, struct

# ---------------------------------------------------------------- CBOR (the subset WebAuthn uses)
def cbor_decode(b, i=0):
    ib = b[i]; mt, ai = ib >> 5, ib & 31; i += 1
    if ai < 24: val = ai
    elif ai == 24: val = b[i]; i += 1
    elif ai == 25: val = struct.unpack(">H", b[i:i + 2])[0]; i += 2
    elif ai == 26: val = struct.unpack(">I", b[i:i + 4])[0]; i += 4
    elif ai == 27: val = struct.unpack(">Q", b[i:i + 8])[0]; i += 8
    else: raise ValueError("cbor: indefinite lengths not supported")
    if mt == 0: return val, i
    if mt == 1: return -1 - val, i
    if mt == 2: return b[i:i + val], i + val
    if mt == 3: return b[i:i + val].decode(), i + val
    if mt == 4:
        out = []
        for _ in range(val):
            v, i = cbor_decode(b, i); out.append(v)
        return out, i
    if mt == 5:
        out = {}
        for _ in range(val):
            k, i = cbor_decode(b, i); v, i = cbor_decode(b, i); out[k] = v
        return out, i
    if mt == 7:
        return {20: False, 21: True, 22: None}.get(ai), i
    raise ValueError("cbor: unsupported type")


def b64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64u_enc(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


# ---------------------------------------------------------------- P-256 ECDSA verify
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def _add(p, q):
    if p is None: return q
    if q is None: return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0: return None
    if p == q: l = (3 * p[0] * p[0] + A) * pow(2 * p[1], -1, P) % P
    else: l = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (l * l - p[0] - q[0]) % P
    return x, (l * (p[0] - x) - p[1]) % P


def _mul(k, p):
    r = None
    while k:
        if k & 1: r = _add(r, p)
        p = _add(p, p); k >>= 1
    return r


def _on_curve(q):
    return (q[1] * q[1] - (q[0] ** 3 + A * q[0] + B)) % P == 0


def der_sig(sig):
    """ECDSA signature from WebAuthn is DER: SEQUENCE { INTEGER r, INTEGER s }."""
    if sig[0] != 0x30: raise ValueError("bad signature")
    i = 2 if sig[1] < 0x80 else 2 + (sig[1] & 0x7f)
    out = []
    for _ in range(2):
        if sig[i] != 0x02: raise ValueError("bad signature")
        ln = sig[i + 1]; out.append(int.from_bytes(sig[i + 2:i + 2 + ln], "big")); i += 2 + ln
    return out


def ecdsa_verify(x, y, msg, sig):
    q = (x, y)
    if not (0 < x < P and 0 < y < P and _on_curve(q)): return False
    r, s = der_sig(sig)
    if not (0 < r < N and 0 < s < N): return False
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    w = pow(s, -1, N)
    pt = _add(_mul(e * w % N, G), _mul(r * w % N, q))
    return pt is not None and pt[0] % N == r


# ---------------------------------------------------------------- RSA PKCS#1 v1.5 SHA-256 verify
DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_verify(n, e, msg, sig):
    k = (n.bit_length() + 7) // 8
    if len(sig) != k: return False
    m = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    want = b"\x00\x01" + b"\xff" * (k - 3 - len(DIGESTINFO) - 32) + b"\x00" + DIGESTINFO + hashlib.sha256(msg).digest()
    return m == want


# ---------------------------------------------------------------- registration and assertion
def parse_auth_data(ad):
    out = {"rp_id_hash": ad[:32], "flags": ad[32], "sign_count": struct.unpack(">I", ad[33:37])[0]}
    if ad[32] & 0x40:                                  # attested credential data present
        cl = struct.unpack(">H", ad[53:55])[0]
        out["cred_id"] = ad[55:55 + cl]
        out["cose"], _ = cbor_decode(ad, 55 + cl)
    return out


def check_client(cd_b64, typ, challenge, origin):
    cd_raw = b64u(cd_b64)
    cd = json.loads(cd_raw)
    if cd.get("type") != typ: raise ValueError("wrong ceremony type")
    if cd.get("challenge") != challenge: raise ValueError("challenge does not match")
    if cd.get("origin") != origin: raise ValueError(f"wrong origin {cd.get('origin')!r}")
    return cd_raw


def register(att_b64, cd_b64, challenge, origin, rp_id):
    """Returns the stored credential: {id, alg, key}. Attestation is not checked ('none'), as for passkeys."""
    check_client(cd_b64, "webauthn.create", challenge, origin)
    att, _ = cbor_decode(b64u(att_b64))
    ad = parse_auth_data(att["authData"])
    if ad["rp_id_hash"] != hashlib.sha256(rp_id.encode()).digest(): raise ValueError("wrong site")
    if not ad["flags"] & 0x01: raise ValueError("user not present")
    if not ad["flags"] & 0x04: raise ValueError("user not verified (Face ID / Touch ID / PIN needed)")
    k = ad["cose"]
    if k.get(3) == -7 and k.get(1) == 2 and k.get(-1) == 1:
        key = {"x": int.from_bytes(k[-2], "big"), "y": int.from_bytes(k[-3], "big")}
        if not _on_curve((key["x"], key["y"])): raise ValueError("bad key")
        alg = "ES256"
    elif k.get(3) == -257 and k.get(1) == 3:
        key = {"n": int.from_bytes(k[-1], "big"), "e": int.from_bytes(k[-2], "big")}
        if key["n"].bit_length() < 2048: raise ValueError("RSA key too short")
        alg = "RS256"
    else:
        raise ValueError("unsupported key type (need ES256 or RS256)")
    return {"id": b64u_enc(ad["cred_id"]), "alg": alg, "key": {k_: str(v) for k_, v in key.items()}, "sign_count": ad["sign_count"]}


def verify_assertion(cred, ad_b64, cd_b64, sig_b64, challenge, origin, rp_id):
    """True or raises. cred is what register() returned."""
    cd_raw = check_client(cd_b64, "webauthn.get", challenge, origin)
    ad_raw = b64u(ad_b64)
    ad = parse_auth_data(ad_raw)
    if ad["rp_id_hash"] != hashlib.sha256(rp_id.encode()).digest(): raise ValueError("wrong site")
    if not ad["flags"] & 0x01: raise ValueError("user not present")
    if not ad["flags"] & 0x04: raise ValueError("user not verified")
    msg = ad_raw + hashlib.sha256(cd_raw).digest()
    sig = b64u(sig_b64)
    k = {a: int(b) for a, b in cred["key"].items()}
    ok = ecdsa_verify(k["x"], k["y"], msg, sig) if cred["alg"] == "ES256" else rsa_verify(k["n"], k["e"], msg, sig)
    if not ok: raise ValueError("signature does not match")
    if ad["sign_count"] and ad["sign_count"] <= cred.get("sign_count", 0):
        raise ValueError("sign counter went backwards: possible cloned key")
    return ad["sign_count"]
