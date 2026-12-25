"""Regenerate HKDF and classical public-key vectors with Python 3 and cryptography."""
import hashlib
import hmac
import itertools
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def derive(seed, epoch, label):
    prk = hmac.digest(bytes(32), seed, hashlib.sha256)
    info = f"svrnty:identity-key:v1:epoch-{epoch}:{label}".encode("ascii")
    first = hmac.digest(prk, info + b"\x01", "sha256")
    if label == "kem":
        return first + hmac.digest(prk, first + info + b"\x02", "sha256")
    return first


def find_seed(label, length=1):
    for counter in itertools.count():
        seed = counter.to_bytes(32, "big")
        raw = derive(seed, 0, label)
        if label == "x25519":
            raw = raw[::-1]  # Before clamping for OpenPGP storage.
        if raw.startswith(bytes(length)):
            return seed


def vector(seed, epoch):
    keys = {k: derive(seed, epoch, k) for k in ("ed", "x25519", "kem", "dsa")}
    for label, cls in (("ed", Ed25519PrivateKey), ("x25519", X25519PrivateKey)):
        public = cls.from_private_bytes(keys[label]).public_key()
        keys[label + "Public"] = public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return dict(seed=seed.hex(), epoch=epoch, **{k: v.hex() for k, v in keys.items()})


if __name__ == "__main__":
    fixed = bytes(range(32))
    print(json.dumps([
        vector(fixed, 0),
        vector(fixed, 1),
        vector(find_seed("ed"), 0),
        vector(find_seed("x25519"), 0),
        vector(find_seed("ed", 2), 0),
    ], indent=2))
