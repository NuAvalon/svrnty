#!/usr/bin/env python3
"""Print independent Know slot v1 vectors. Run with python3 scripts/know-slot-kat.py."""
import hashlib
import hmac
import json


def lp(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def mac(key: bytes, data: bytes) -> bytes:
    return hmac.digest(key, data, "sha256")


def main() -> None:
    key = bytes(reversed(range(32)))
    p = bytes(range(32, 64))
    v = bytes(range(96, 128))
    viewer = bytes(reversed(range(128, 160)))

    # RFC 5869 with no salt. One expansion block gives the full 32 bytes.
    info = lp(b"svrnty:know-slot:v1") + lp(p.hex().encode()) + lp(v.hex().encode())
    prk = mac(bytes(32), key)
    know = mac(prk, info + b"\x01")

    t = mac(know, lp(b"t") + lp(viewer))[:16]
    k = mac(know, lp(b"k") + lp(viewer))[:16]
    c = hashlib.sha256(lp(b"svrnty:know-slot-c:v1") + lp(k) + lp(v)).digest()[:16]
    z = hashlib.sha256(lp(b"svrnty:know-slot-z:v1") + lp(t) + lp(p)).digest()[:16]
    print(json.dumps({
        "K": key.hex(), "P": p.hex(), "V": v.hex(), "viewer": viewer.hex(),
        "K_know": know.hex(), "slotP": (t + c).hex(), "slotV": (z + k).hex(),
        "lookup": z.hex(),
    }, indent=2))


if __name__ == "__main__":
    main()
