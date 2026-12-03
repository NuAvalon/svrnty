#!/usr/bin/env python3
"""Independent reference for the trust-line slot primitives (src/lib/trust/trust-line-slot.ts).

Standard library only: HKDF-SHA256 (RFC 5869) and the framing are written out here and share no code with the
TypeScript, so the known-answer vectors pinned in trust-line-slot.test.ts come from a second implementation.

For a mutually trusting pair, the LOWER fingerprint presents and the HIGHER vouches. Both phones hold the pair secret
k_BS (X25519 of the two identity keys, then HKDF; crypto/mutual-trust.ts deriveSharedSecret).

    K_line = HKDF-SHA256(k_BS, salt = none, info = 'svrnty-trust-line-v1' || LP(fp_presenter) || LP(fp_voucher), 32)
    x      = HMAC-SHA256(K_line, fp_viewer(32 raw) || u64be(roll))             the presenter's slot for that viewer
    z      = SHA-256(LP('svrnty-trust-line-vouch-v1') || LP(x) || LP(fp_presenter(32 raw)))   the voucher's slot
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


def line_key(k_bs: bytes, fp_presenter: str, fp_voucher: str) -> bytes:
    assert fp_presenter < fp_voucher
    info = INFO + lp(fp_presenter.encode()) + lp(fp_voucher.encode())
    return hkdf_sha256(k_bs, b"", info, 32)


def present(k_line: bytes, fp_viewer: str, roll: int) -> bytes:
    return hmac.new(k_line, bytes.fromhex(fp_viewer) + struct.pack(">Q", roll), hashlib.sha256).digest()


def vouch(x: bytes, fp_presenter: str) -> bytes:
    return hashlib.sha256(lp(VOUCH_DOMAIN) + lp(x) + lp(bytes.fromhex(fp_presenter))).digest()


def main() -> None:
    k_bs = bytes([0x5A]) * 32
    lo, hi = "22" * 32, "33" * 32
    viewer, viewer2 = "44" * 32, "11" * 32
    k = line_key(k_bs, lo, hi)
    x = present(k, viewer, 20061)
    print(json.dumps({
        "k_bs_hex": k_bs.hex(),
        "presenter_fp": lo,
        "voucher_fp": hi,
        "viewer_fp": viewer,
        "viewer2_fp": viewer2,
        "roll": 20061,
        "k_line_hex": k.hex(),
        "present_hex": x.hex(),
        "vouch_hex": vouch(x, lo).hex(),
        "present_next_roll_hex": present(k, viewer, 20062).hex(),
        "present_viewer2_hex": present(k, viewer2, 20061).hex(),
        "present_roll_max_hex": present(k, viewer, 2**32 - 1).hex(),
    }, indent=2))


if __name__ == "__main__":
    main()
