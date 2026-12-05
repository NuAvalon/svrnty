#!/usr/bin/env python3
"""Known-answer reference for src/lib/trust/psi-section.ts. Standard library only; an independent implementation of the region layout.
It self-tests its x25519 against the RFC 7748 vector before it emits anything.
Layout of the Know region (N = 64): kind u8 | session id 16 | expiry u32be (a roll number) | flags u32be (0) | share field 32 | body.
 initiate body = N own points | N filler points; respond body = N own points | N re-blinded points; cover body = 2N filler points.
 Points are x25519 outputs (canonical, top bit 0). The filler here is deterministic; the real codec takes the filler it is given.
Usage: python3 scripts/psi-section-kat.py [out.json]   (prints the constants, writes the vectors the test pins)"""
import hashlib, json, struct, sys
P = 2**255 - 19; A24 = 121665
def _cl(k):
    k = bytearray(k); k[0] &= 248; k[31] &= 127; k[31] |= 64; return int.from_bytes(k, 'little')
def x25519(k, u):
    k = _cl(k); x1 = int.from_bytes(u, 'little') & ((1 << 255) - 1); x2, z2, x3, z3, sw = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1; sw ^= kt
        if sw: x2, x3, z2, z3 = x3, x2, z3, z2
        sw = kt
        a = (x2 + z2) % P; aa = a * a % P; b = (x2 - z2) % P; bb = b * b % P; e = (aa - bb) % P
        c = (x3 + z3) % P; d = (x3 - z3) % P; da = d * a % P; cb = c * b % P
        x3 = (da + cb) ** 2 % P; z3 = x1 * (da - cb) ** 2 % P; x2 = aa * bb % P; z2 = e * (aa + A24 * e) % P
    if sw: x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, 'little')
# RFC 7748 section 5.2 vector 1
_k = bytes.fromhex('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4')
_u = bytes.fromhex('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c')
assert x25519(_k, _u).hex() == 'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552', 'x25519 self-test FAILED'
BASE = (9).to_bytes(32, 'little')
def pt(label, i): return x25519(hashlib.sha256(f'psi-section-kat:{label}:{i}'.encode()).digest(), BASE)
N = 64; SHARE = hashlib.sha256(b'psi-section-kat:share').digest(); REGION = 1 + 16 + 4 + 4 + 32 + 2 * N * 32
SESSION = hashlib.sha256(b'psi-section-kat:session').digest()[:16]
HDR = lambda kind, exp, rsv=0: bytes([kind]) + SESSION + struct.pack('>II', exp, rsv) + SHARE
_C = {}
def region(kind, exp=7, rsv=0):
    key = (kind, exp, rsv)
    if key not in _C: _C[key] = _region(kind, exp, rsv)
    return _C[key]
def _region(kind, exp, rsv):
    own = b''.join(pt('own', i) for i in range(N))
    if kind == 1: body = own + b''.join(pt('fill', i) for i in range(N))
    elif kind == 2: body = own + b''.join(x25519(hashlib.sha256(f'psi-section-kat:scalar:{i}'.encode()).digest(), pt('own', i)) for i in range(N))
    else: body = b''.join(pt('cover', i) for i in range(2 * N))
    r = HDR(kind, exp, rsv) + body; assert len(r) == REGION; return r
SMALL = {  # libsodium small-order / non-canonical u-coordinates; each MUST be refused; all are checked below by scalar-mult
 'u=0': '00' * 32, 'u=1': '01' + '00' * 31,
 'order8_a': 'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
 'order8_b': '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
 'u=p-1': 'ec' + 'ff' * 30 + '7f', 'u=p (non-canonical)': 'ed' + 'ff' * 30 + '7f', 'u=p+1 (non-canonical)': 'ee' + 'ff' * 30 + '7f'}
mult8 = hashlib.sha256(b'x').digest()  # any scalar: clamping makes it a multiple of 8, so a small-order point maps to u=0
for name, h in SMALL.items():
    assert x25519(mult8, bytes.fromhex(h)) == bytes(32), f'{name} is not small-order under this reference'
out = {'constants': {'N': N, 'KNOW_REGION_BYTES': REGION, 'header_bytes': 57, 'share_hex': SHARE.hex(), 'PSI_SECTION_BYTES_with_128_reserve': REGION + 128},
       'session_hex': SESSION.hex(), 'header_hex': {'cover': HDR(0, 7).hex(), 'initiate': HDR(1, 7).hex(), 'respond': HDR(2, 7).hex()},
       'region_sha256': {k: hashlib.sha256(region(v)).hexdigest() for k, v in (('cover', 0), ('initiate', 1), ('respond', 2))},
       'first_96_hex': {k: region(v)[:96].hex() for k, v in (('cover', 0), ('initiate', 1), ('respond', 2))},
       'all_points_top_bit_zero': all(((region(v)[25 + 32 * j + 31]) & 0x80) == 0 for v in (0, 1, 2) for j in range(2 * N)),
       'small_order_must_refuse': SMALL,
       'neg_regions_sha256': {'reserved_nonzero(respond)': hashlib.sha256(region(2, 7, 1)).hexdigest()},
       'rfc7748_selftest': 'pass'}
json.dump(out, open(sys.argv[1] if len(sys.argv) > 1 else 'psi-section-kat-vectors.json', 'w'), indent=1)
print(json.dumps({k: out[k] for k in ('constants', 'all_points_top_bit_zero', 'rfc7748_selftest')}))
