"""A mailbox is bounded by pending BYTES and a per-sender byte share, never by a message count; /retrieve pages.

Conditions: C1 a full mailbox answers like any other send (SEND_ACK, the cell sinks);
C2 fetching pages through thousands of rows (LIMIT + ack), tested with 2,000; C3 one sender's share, so one allowed sender
can't fill a mailbox. Run alone (per-file, like the other satellite tests).
"""
import base64
import os
import secrets
import sqlite3
import tempfile

import pytest
from fastapi.testclient import TestClient

os.environ["SATELLITE_DATA"] = tempfile.mkdtemp(prefix="satellite-bytescap-test-")
os.environ.setdefault("SATELLITE_MODE", "full")

import satellite  # noqa: E402

# 256 distinct byte values: entropy exactly 8 bits, so reject_plaintext (refuses < 6.5) passes it EVERY run. A random
# 120-byte blob averages 6.48 and was refused about half the time (measured 12-23).
SMALL = base64.b64encode(bytes(__import__("random").Random(7).sample(range(256), 256))).decode()   # 344 chars
ACK = b'{"status":"queued"}'


def fp() -> str:
    return secrets.token_hex(32)


@pytest.fixture()
def world(monkeypatch):
    monkeypatch.setattr(satellite, "verify_request_signature", lambda *a, **k: True)
    monkeypatch.setattr(satellite, "check_identity_send_rate", lambda *a, **k: True)
    monkeypatch.setattr(satellite._rate_limiter, "check", lambda ip, path: (True, 999))
    satellite.init_db()
    satellite.init_block_table()
    db = sqlite3.connect(str(satellite.DB_PATH))
    have = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    for t in ("messages", "send_sink", "allowed_senders", "blocks", "audit_log"):
        if t in have:
            db.execute(f"DELETE FROM {t}")
    db.commit()
    return TestClient(satellite.app), db


def register(db, *fps):
    for x in fps:
        db.execute("INSERT OR IGNORE INTO identities (fingerprint, public_key, registered_at) VALUES (?, ?, ?)",
                   (x, "pk-" + x[:8], satellite.now_iso()))
    db.commit()


def allow(db, owner, *senders):
    for s in senders:
        db.execute("INSERT OR IGNORE INTO allowed_senders (owner_fingerprint, sender_fingerprint, added_at) VALUES (?, ?, ?)",
                   (owner, s, satellite.now_iso()))
    db.commit()


def send(client, recipient, sender, blob=SMALL):
    return client.post("/send", json={"recipient": recipient, "sender_fingerprint": sender, "encrypted_blob": blob, "signature": "1:sig"})


def queued(db, owner):
    return db.execute("SELECT COUNT(*) FROM messages WHERE recipient = ? AND retrieved = 0", (owner,)).fetchone()[0]


def sunk(db, owner):
    return db.execute("SELECT COUNT(*) FROM send_sink WHERE recipient = ?", (owner,)).fetchone()[0]


def test_two_thousand_small_cells_all_reach_one_mailbox(world):
    """The old 1,000-message cap refused (sank) everything past 1,000 while the box held ~200 KB."""
    client, db = world
    owner = fp()
    senders = [fp() for _ in range(20)]
    register(db, owner, *senders)
    allow(db, owner, *senders)
    replies = {send(client, owner, senders[i % 20]).content for i in range(2000)}
    assert replies == {ACK}
    assert queued(db, owner) == 2000 and sunk(db, owner) == 0


def test_retrieve_pages_through_two_thousand_with_ack(world):
    client, db = world
    owner, sender = fp(), fp()
    register(db, owner, sender)
    rows = [(owner, sender, SMALL, satellite.now_iso()) for _ in range(2000)]
    db.executemany("INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)", rows)
    db.commit()
    cap = getattr(satellite, "RETRIEVE_LIMIT_MAX", 200)   # on the old code a page was the whole mailbox: fail on that, not on a name
    seen, pages = [], 0
    while True:
        page = client.get(f"/retrieve/{owner}", params={"limit": 10_000}, headers={"X-Signature": "1:sig"}).json()["messages"]
        assert len(page) <= cap
        if not page:
            break
        ids = [m["id"] for m in page]
        seen += ids
        pages += 1
        assert client.post(f"/ack/{owner}", json={"message_ids": ids}, headers={"X-Signature": "1:sig"}).status_code == 200
        assert pages < 100, "paging never ended"
    assert len(seen) == 2000 and len(set(seen)) == 2000
    assert pages == -(-2000 // cap)


def test_a_mailbox_full_in_bytes_sinks_with_the_same_reply(world, monkeypatch):
    """C1: full = SEND_ACK and the cell sinks, whether the box is full or not."""
    client, db = world
    monkeypatch.setattr(satellite, "MAILBOX_BYTES_CAP", 10 * len(SMALL), raising=False)
    owner, sender, other = fp(), fp(), fp()
    register(db, owner, sender, other)
    allow(db, owner, sender, other)
    db.executemany("INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)",
                   [(owner, other, SMALL, satellite.now_iso()) for _ in range(10)])
    db.commit()
    r = send(client, owner, sender)
    assert (r.status_code, r.content) == (200, ACK)
    assert queued(db, owner) == 10 and sunk(db, owner) == 1


def test_the_bytes_cap_counts_only_unretrieved_cells(world, monkeypatch):
    client, db = world
    monkeypatch.setattr(satellite, "MAILBOX_BYTES_CAP", 10 * len(SMALL), raising=False)
    owner, sender, other = fp(), fp(), fp()
    register(db, owner, sender, other)
    allow(db, owner, sender, other)
    db.executemany("INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at, retrieved) VALUES (?, ?, ?, ?, 1)",
                   [(owner, other, SMALL, satellite.now_iso()) for _ in range(10)])
    db.commit()
    assert send(client, owner, sender).content == ACK
    assert queued(db, owner) == 1 and sunk(db, owner) == 0


def test_the_sender_share_counts_only_unretrieved_cells(world, monkeypatch):
    """C4: a contact whose past cells already filled its share, all of them fetched, still
    delivers. A share that counted fetched cells would sink them forever, and silently: a sink answers like a delivery."""
    client, db = world
    monkeypatch.setattr(satellite, "SENDER_BYTES_SHARE", 5 * len(SMALL), raising=False)
    owner, sender = fp(), fp()
    register(db, owner, sender)
    allow(db, owner, sender)
    db.executemany("INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at, retrieved) VALUES (?, ?, ?, ?, 1)",
                   [(owner, sender, SMALL, satellite.now_iso()) for _ in range(8)])
    db.commit()
    assert send(client, owner, sender).content == ACK
    assert queued(db, owner) == 1 and sunk(db, owner) == 0

def test_one_sender_cannot_fill_a_mailbox_past_its_share(world, monkeypatch):
    """C3: the sender over its share sinks; another allowed sender still reaches the same mailbox."""
    client, db = world
    monkeypatch.setattr(satellite, "SENDER_BYTES_SHARE", 5 * len(SMALL), raising=False)
    owner, loud, quiet = fp(), fp(), fp()
    register(db, owner, loud, quiet)
    allow(db, owner, loud, quiet)
    replies = {send(client, owner, loud).content for _ in range(8)}
    assert replies == {ACK}
    assert queued(db, owner) == 5 and sunk(db, owner) == 3
    assert send(client, owner, quiet).content == ACK
    assert queued(db, owner) == 6


def test_delivered_box_full_and_share_full_answer_byte_identical(world, monkeypatch):
    """"you've filled your share of this box" must never be an answer anyone can read. Status, body and
    every header but the date are the same for a delivered send, a box full in bytes and a sender over its share."""
    client, db = world
    monkeypatch.setattr(satellite, "MAILBOX_BYTES_CAP", 4 * len(SMALL), raising=False)
    monkeypatch.setattr(satellite, "SENDER_BYTES_SHARE", 2 * len(SMALL), raising=False)
    owner_a, owner_b, loud, other = fp(), fp(), fp(), fp()
    register(db, owner_a, owner_b, loud, other)
    allow(db, owner_a, loud, other)
    allow(db, owner_b, loud, other)
    db.executemany("INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)",
                   [(owner_b, other, SMALL, satellite.now_iso()) for _ in range(4)])   # owner_b's box is full in bytes
    db.commit()

    def shape(r):
        return r.status_code, r.content, tuple(sorted((k.lower(), v) for k, v in r.headers.items() if k.lower() != "date"))

    delivered = [shape(send(client, owner_a, loud)) for _ in range(2)]   # within the share: both delivered
    share_full = shape(send(client, owner_a, loud))                       # third: over the share, sinks
    box_full = shape(send(client, owner_b, loud))                         # owner_b full in bytes, sinks
    assert queued(db, owner_a) == 2 and sunk(db, owner_a) == 1 and sunk(db, owner_b) == 1
    assert {delivered[0], delivered[1], share_full, box_full} == {delivered[0]}


def test_no_message_count_cap_is_left():
    assert not hasattr(satellite, "MAX_QUEUE_PER_IDENTITY")
    assert satellite.MAILBOX_BYTES_CAP == 128 * 1024 * 1024
    assert satellite.SENDER_BYTES_SHARE == satellite.MAILBOX_BYTES_CAP // 100
