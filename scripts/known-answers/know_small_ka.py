"""Independent SMALL and letter vectors. Print each digest and the complete wire bytes."""
from hashlib import sha256
import hmac


def be(n, width=2):
    return n.to_bytes(width, 'big')


def lp(value):
    return be(len(value), 4) + value


edition = bytes(range(16))
field = bytes(range(100))


def original(size):
    return [sha256(be(i)).digest() for i in range(size)]


def vector(name, wire):
    print(name, sha256(wire).hexdigest(), wire.hex())
    return wire


def small(name, places, changes):
    body = edition + be(len(changes), 1)
    for place, value in sorted(changes):
        body += be(place) + value
        places[place] = value
    after = edition + be(len(places)) + b''.join(places)
    return vector(name, body + sha256(after).digest())


def letter(name, kind, part=b''):
    wire = be(kind, 1) + field + be(len(part)) + part
    vector(name, wire)


places = original(240)
small('add', places, [(5, b'\xaa' * 32)])
message = lp(b'svrnty:know-pad:v1') + lp(b'\xab' * 32) + lp(edition) + be(5) + be(2, 4)
padding = hmac.digest(bytes(range(32)), message, 'sha256')
small('hide', places, [(5, padding)])
large = small('large', original(1920), [(1919 - 79*i, bytes([i])*32) for i in range(24)])
letter('small', 1, large)
letter('ask', 2)
letter('field-only', 3)
