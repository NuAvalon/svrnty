#!/usr/bin/env python3
"""Independent reference for the roll frame's signed bytes (src/lib/sync/roll-frame/roll-frame.ts).

Standard library only, sharing no code with the TypeScript, so the known-answer vectors pinned in
roll-frame.test.ts come from a second implementation.

    header (169 B) = u8 version(=1) || u32be roll || u32be roll_seq || sender_fp(32 raw) || recipient_fp(32 raw)
                     || u32be CARD_SECTION_BYTES || u32be TABLE_BYTES || u32be PSI_SECTION_BYTES
                     || pass(32) || pass_id(16 raw) || u32be pass_seq || v2 mailbox_id(32 raw, the hex after 'mbx2_')
    card section   = u32be len(delta) || delta || zeros, exactly CARD_SECTION_BYTES
    digest         = SHA-256( LP("svrnty:roll-frame:v1") || LP(header) || LP(card section) || LP(table) || LP(psi) )
    LP(x)          = uint32_be(len(x)) || x      (src/lib/crypto/lp-tlv.ts)

The signature is the existing hybrid signWithEnvelope over hex(digest); it is not re-implemented here.

Run: python3 scripts/roll-frame-kat.py        (prints the vectors as JSON)
"""
import hashlib
import json
import struct

DOMAIN = b"svrnty:roll-frame:v1"
CARD_SECTION_BYTES = 6756  # 22,811 plaintext - 73 gate part - 6,732 signatures - 169 header - 4,800 table - 4,281 psi
TABLE_BYTES = 150 * 32
PSI_SECTION_BYTES = 4281  # Know part 4,153 (incl. the 32-byte share field) + trust sub-record 128


def lp(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def header(roll: int, roll_seq: int, sender: str, recipient: str, pass_: bytes, pass_id: str, pass_seq: int, mailbox: str) -> bytes:
    h = (bytes([1]) + struct.pack(">II", roll, roll_seq) + bytes.fromhex(sender) + bytes.fromhex(recipient)
         + struct.pack(">III", CARD_SECTION_BYTES, TABLE_BYTES, PSI_SECTION_BYTES)
         + pass_ + bytes.fromhex(pass_id) + struct.pack(">I", pass_seq) + bytes.fromhex(mailbox))
    assert len(h) == 169
    return h


def card_section(delta: bytes) -> bytes:
    body = struct.pack(">I", len(delta)) + delta
    return body + bytes(CARD_SECTION_BYTES - len(body))


def digest(h: bytes, card: bytes, table: bytes, psi: bytes) -> bytes:
    return hashlib.sha256(lp(DOMAIN) + lp(h) + lp(card) + lp(table) + lp(psi)).digest()


def vectors():
    sender, recipient, mailbox, pass_id = "11" * 32, "22" * 32, "44" * 32, "55" * 16
    h = header(20061, 0, sender, recipient, bytes([0x33]) * 32, pass_id, 7, mailbox)
    card = card_section(b'{"display_name":"Sally"}')
    table = bytes((i * 7) & 0xFF for i in range(TABLE_BYTES))
    psi = bytes((i * 13 + 5) & 0xFF for i in range(PSI_SECTION_BYTES))
    h_next = header(20062, 0, sender, recipient, bytes([0x33]) * 32, pass_id, 7, mailbox)
    h_pulled = header(20061, 1, sender, recipient, bytes([0x33]) * 32, pass_id, 7, mailbox)
    return {
        "header_hex": h.hex(),
        "card_section_sha256": hashlib.sha256(card).hexdigest(),
        "card_section_prefix_hex": card[:32].hex(),
        "digest_hex": digest(h, card, table, psi).hex(),
        "digest_next_roll_hex": digest(h_next, card, table, psi).hex(),
        "digest_pulled_forward_hex": digest(h_pulled, card, table, psi).hex(),
        "digest_empty_card_hex": digest(h, card_section(b""), table, psi).hex(),
    }


if __name__ == "__main__":
    print(json.dumps(vectors(), indent=2))
