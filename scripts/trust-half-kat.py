#!/usr/bin/env python3
"""Print independent Trust field vectors with python3 scripts/trust-half-kat.py."""
import hmac
import json


def lp(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def mac(key: bytes, data: bytes) -> bytes:
    return hmac.digest(key, data, "sha256")


def main() -> None:
    key = bytes(reversed(range(32)))
    lo, hi = bytes(range(32, 64)), bytes(range(96, 128))
    shares = {lo: bytes(range(192, 224)), hi: bytes(range(64, 96))}
    restore = {lo: bytes(range(128, 144)), hi: bytes(range(144, 160))}
    pair = lp(lo.hex().encode()) + lp(hi.hex().encode())

    # RFC 5869, no salt and one expansion block.
    prk = mac(bytes(32), key)
    half_key = mac(prk, lp(b"svrnty:trust-half:v1") + pair + b"\x01")
    vectors = []
    for g in (0, 1, 2**32 - 1):
        counter = g.to_bytes(4, "big")
        info = (lp(b"svrnty:trust-half-bond:v1") + pair + lp(counter)
                + lp(shares[lo]) + lp(shares[hi]))
        bond = mac(prk, info + b"\x01")
        for sender, peer in ((lo, hi), (hi, lo)):
            share = shares[sender]
            half = mac(half_key, lp(sender) + lp(counter) + lp(share))
            field = counter + share + half + restore[sender] + restore[peer]
            vectors.append(dict(g=g, sender=sender.hex(), half=half.hex(),
                                field=field.hex(), bond=bond.hex()))
    print(json.dumps(dict(K=key.hex(), vectors=vectors), indent=2))


if __name__ == "__main__":
    main()
