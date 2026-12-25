#!/usr/bin/env python3
"""Minimal pure-Python Ed25519 (RFC 8032), zero dependencies.

Standard-library only so the memory gate and its offline verifier can both
run without pip installs. Verified against RFC 8032 test vectors.
Signing uses a seed; verification needs only the 32-byte public key, which is
what enables third-party verification without any secret material.
"""
import hashlib

# 2026-12-22 Phase2: optional native RFC 8032 fast path. Byte-identical to the
# pure-Python implementation below (verified on RFC 8032 vectors), but signing
# drops from ~0.20s to <0.001s at 100k scale. Zero-dependency guarantee is
# preserved: any import or call failure falls back to the pure-Python path.
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _FastPriv, Ed25519PublicKey as _FastPub)
    from cryptography.hazmat.primitives import serialization as _FastSer
    from cryptography.exceptions import InvalidSignature as _FastInvalid
except Exception:
    _FastPriv = _FastPub = _FastSer = _FastInvalid = None

P = 2 ** 255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)
L = 2 ** 252 + 27742317777372353535851937790883648493
_BY = (4 * pow(5, P - 2, P)) % P
B = (None, _BY)
_BY_X = None


def _inv(x):
    return pow(x, P - 2, P)


def _xrecover(y):
    xx = (y * y - 1) * _inv(D * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * I) % P
    if x % 2 != 0:
        x = P - x
    return x


B = (_xrecover(_BY) % P, _BY)


def _edwards(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    k = (D * x1 * x2 * y1 * y2) % P
    x3 = ((x1 * y2 + x2 * y1) * _inv(1 + k)) % P
    y3 = ((y1 * y2 + x1 * x2) * _inv(1 - k)) % P
    return (x3 % P, y3 % P)


def _scalarmult(pt, e):
    if e == 0:
        return (0, 1)
    q = _scalarmult(pt, e // 2)
    q = _edwards(q, q)
    if e & 1:
        q = _edwards(q, pt)
    return q


def _encode(pt):
    x, y = pt
    return ((y | (x << 255)) % (1 << 256)).to_bytes(32, "little")


def _decode(b):
    n = int.from_bytes(b, "little")
    sign_bit = n >> 255
    y = n & ((1 << 255) - 1)
    x = _xrecover(y)
    # RFC 8032: choose the x whose low bit matches the encoded sign bit.
    if (x & 1) != sign_bit:
        x = P - x
    return (x % P, y % P)


def _hint(msg):
    return int.from_bytes(hashlib.sha512(msg).digest(), "little")


def public_key(seed):
    """32-byte public key from a 32-byte secret seed."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    if _FastPriv is not None:
        try:
            return _FastPriv.from_private_bytes(seed).public_key().public_bytes(
                _FastSer.Encoding.Raw, _FastSer.PublicFormat.Raw)
        except Exception:
            pass
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    return _encode(_scalarmult(B, a))


def sign(message, seed):
    """64-byte signature over bytes message using a 32-byte seed."""
    if isinstance(message, str):
        message = message.encode("utf-8")
    if _FastPriv is not None and len(seed) == 32:
        try:
            return _FastPriv.from_private_bytes(seed).sign(message)
        except Exception:
            pass
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    prefix = h[32:]
    pk = public_key(seed)
    r = _hint(prefix + message) % L
    R = _encode(_scalarmult(B, r))
    k = _hint(R + pk + message) % L
    S = (r + k * a) % L
    return R + S.to_bytes(32, "little")


def verify(signature, message, pk):
    """True iff signature is valid for message under pk (public key only)."""
    try:
        if len(signature) != 64 or len(pk) != 32:
            return False
        if isinstance(message, str):
            message = message.encode("utf-8")
        if _FastPub is not None:
            try:
                _FastPub.from_public_bytes(pk).verify(signature, message)
                return True
            except _FastInvalid:
                return False
            except Exception:
                pass
        R = signature[:32]
        S = int.from_bytes(signature[32:], "little")
        if S >= L:
            return False
        k = _hint(R + pk + message) % L
        lhs = _encode(_scalarmult(B, S))
        rhs = _encode(_edwards(_decode(R), _scalarmult(_decode(pk), k)))
        return lhs == rhs
    except Exception:
        return False


if __name__ == "__main__":
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    exp_pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    exp_sig = ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
               "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert public_key(seed).hex() == exp_pk, "RFC8032 public key mismatch"
    assert sign(b"", seed).hex() == exp_sig, "RFC8032 signature mismatch"
    assert verify(bytes.fromhex(exp_sig), b"", bytes.fromhex(exp_pk))
    assert not verify(bytes.fromhex(exp_sig), b"tampered", bytes.fromhex(exp_pk))
    print("ED25519_MINI_OK")
