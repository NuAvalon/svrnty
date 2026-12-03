#!/usr/bin/env python3
"""Independent reference for the trust-line slot primitives (src/lib/trust/trust-line-slot.ts).

Standard library only: HKDF-SHA256 (RFC 5869) and the framing are written out here and share no code with the
TypeScript, so the known-answer vectors pinned in trust-line-slot.test.ts come from a second implementation.

For a mutually trusting pair, the LOWER fingerprint presents (P) and the HIGHER vouches (V). Both phones hold the
pair secret k_BS (X25519 of the two identity keys, then HKDF; crypto/mutual-trust.ts deriveSharedSecret).

    K_line = HKDF-SHA256(k_BS, salt = none, info = 'svrnty-trust-line-v1' || LP(fp_P) || LP(fp_V), 32)
    t      = HMAC-SHA256(K_line, 't' || fp_viewer(32 raw) || u64be(roll))[:16]
    k      = HMAC-SHA256(K_line, 'k' || fp_viewer(32 raw) || u64be(roll))[:16]
    c(k,V) = SHA-256(LP('svrnty-trust-line-c-v1') || LP(k) || LP(fp_V(32 raw)))[:16]
    z(t,P) = SHA-256(LP('svrnty-trust-line-vouch-v1') || LP(t) || LP(fp_P(32 raw)))[:16]
    P's slot = t || c(k, V)        V's slot = z(t, P) || k
    LP(b)  = uint32_be(len(b)) || b      (src/lib/crypto/lp-tlv.ts)

fp strings are 64 lowercase hex; inside LP() in K_line they are the UTF-8 hex string (as psi-epoch-note does),
elsewhere the 32 raw bytes.

Run: python3 scripts/trust-line-kat.py        (prints the vectors as JSON)
"""
import hashlib
import hmac
import json
import struct

INFO = b"svrnty-trust-line-v1"
VOUCH_DOMAIN = b"svrnty-trust-line-vouch-v1"
CHECK_DOMAIN = b"svrnty-trust-line-c-v1"


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def lp(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def line_key(k_bs: bytes, fp_p: str, fp_v: str) -> bytes:
    assert fp_p < fp_v
    return hkdf_sha256(k_bs, b"", INFO + lp(fp_p.encode()) + lp(fp_v.encode()), 32)


def prf16(k_line: bytes, label: bytes, fp_viewer: str, roll: int) -> bytes:
    return hmac.new(k_line, label + bytes.fromhex(fp_viewer) + struct.pack(">Q", roll), hashlib.sha256).digest()[:16]


def slots(k_line: bytes, fp_p: str, fp_v: str, fp_viewer: str, roll: int):
    t = prf16(k_line, b"t", fp_viewer, roll)
    k = prf16(k_line, b"k", fp_viewer, roll)
    c = hashlib.sha256(lp(CHECK_DOMAIN) + lp(k) + lp(bytes.fromhex(fp_v))).digest()[:16]
    z = hashlib.sha256(lp(VOUCH_DOMAIN) + lp(t) + lp(bytes.fromhex(fp_p))).digest()[:16]
    return t + c, z + k


def main() -> None:
    k_bs = bytes([0x5A]) * 32
    lo, hi = "22" * 32, "33" * 32
    viewer, viewer2 = "44" * 32, "11" * 32
    k = line_key(k_bs, lo, hi)
    p, v = slots(k, lo, hi, viewer, 20061)
    print(json.dumps({
        "k_bs_hex": k_bs.hex(),
        "presenter_fp": lo,
        "voucher_fp": hi,
        "viewer_fp": viewer,
        "viewer2_fp": viewer2,
        "roll": 20061,
        "k_line_hex": k.hex(),
        "presenter_slot_hex": p.hex(),
        "voucher_slot_hex": v.hex(),
        "presenter_slot_next_roll_hex": slots(k, lo, hi, viewer, 20062)[0].hex(),
        "voucher_slot_viewer2_hex": slots(k, lo, hi, viewer2, 20061)[1].hex(),
        "presenter_slot_roll_max_hex": slots(k, lo, hi, viewer, 2**32 - 1)[0].hex(),
    }, indent=2))


if __name__ == "__main__":
    main()
