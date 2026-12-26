# Known answers for know-tables.ts, computed with hmac and hashlib only (no app code).
import hashlib, hmac, struct

def lp(b: bytes) -> bytes:
    return struct.pack('>I', len(b)) + b

def pad(pad_key: bytes, viewer_hex: str, edition: bytes, place: int, writes: int) -> bytes:
    msg = lp(b'svrnty:know-pad:v1') + lp(bytes.fromhex(viewer_hex)) + lp(edition) + struct.pack('>HI', place, writes)
    return hmac.new(pad_key, msg, hashlib.sha256).digest()

def table(edition: bytes, places: bytes) -> bytes:
    return edition + struct.pack('>H', len(places) // 32) + places

KEY = bytes(range(32))
VIEWER = 'ab' * 32
ED = bytes([0x11] * 16)
print('PAD_0_0', pad(KEY, VIEWER, ED, 0, 0).hex())
print('PAD_1919_7', pad(KEY, VIEWER, ED, 1919, 7).hex())
# a 240-place table: place 5 holds the slot 0x22*32, every other place padding with writes 0
places = b''.join((bytes([0x22] * 32) if p == 5 else pad(KEY, VIEWER, ED, p, 0)) for p in range(240))
t = table(ED, places)
print('FULL240_LEN', len(t))
print('FULL240_SHA256', hashlib.sha256(t).hexdigest())
