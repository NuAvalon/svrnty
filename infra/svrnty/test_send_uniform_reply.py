"""A cut person's resync fails like an offline contact: after the sender's own checks
(signature, per-identity rate, plaintext), /send gives ONE reply, after the same work, whatever the sender's standing:
allowed, blocked (either way), removed, unknown recipient, or a full queue. Before this change the satellite answered
{"message_id": -1, "pending": 0} to a blocked sender, 403 "Not in recipient's allowed senders list" to a removed one,
404 "Recipient not registered" for a gone account, and told every allowed sender the recipient's unread count.

Run (from infra/svrnty): PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest test_send_uniform_reply.py -q
Signatures and the per-identity rate are stubbed: they are the sender's own checks, covered elsewhere.
"""
import ast
import os
import re
import secrets
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ["SATELLITE_DATA"] = tempfile.mkdtemp(prefix="satellite-uniform-test-")   # assigned, never setdefault: a satellite container sets /data
os.environ.setdefault("SATELLITE_MODE", "full")
import satellite  # noqa: E402

REAL_RATE = satellite.check_identity_send_rate

HERE = Path(__file__).resolve().parent
BLOB = __import__("base64").b64encode(bytes(__import__("random").Random(7).sample(range(256), 256))).decode()
# all 256 byte values once (entropy 8.0): a random 160-byte draw sat near reject_plaintext's 6.5 floor (min 6.55 in 2,000)


def fp() -> str:
    return secrets.token_hex(32)


@pytest.fixture()
def world(monkeypatch):
    monkeypatch.setattr(satellite, "verify_request_signature", lambda *a, **k: True)
    monkeypatch.setattr(satellite, "check_identity_send_rate", lambda *a, **k: True)
    monkeypatch.setattr(satellite._rate_limiter, "check", lambda ip, path: (True, 999))
    monkeypatch.setattr(satellite, "MAILBOX_BYTES_CAP", 2 * len(BLOB))  # the queue is bounded by bytes; two blobs fill it
    satellite.init_db()
    satellite.init_block_table()
    db = sqlite3.connect(str(satellite.DB_PATH))
    have = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    satellite.init_contact_card_table()
    have = have | {"contact_cards"}
    for t in ("messages", "send_sink", "allowed_senders", "blocks", "audit_log", "contact_cards", "card_sink"):
        if t in have:   # send_sink is new in this change: without it the tests below must FAIL on behaviour, not error here
            db.execute(f"DELETE FROM {t}")
    db.commit()
    return TestClient(satellite.app), db


def register(db, *fps):
    for x in fps:
        db.execute("INSERT OR IGNORE INTO identities (fingerprint, public_key, registered_at) VALUES (?, ?, ?)",
                   (x, "pk-" + x[:8], satellite.now_iso()))
    db.commit()


def allow(db, owner, sender):
    db.execute("INSERT OR IGNORE INTO allowed_senders (owner_fingerprint, sender_fingerprint, added_at) VALUES (?, ?, ?)",
               (owner, sender, satellite.now_iso()))
    db.commit()


def block(db, blocker, blocked):
    db.execute("INSERT OR IGNORE INTO blocks (blocker, blocked, created_at) VALUES (?, ?, ?)",
               (blocker, blocked, satellite.now_iso()))
    db.commit()


def send(client, recipient, sender, blob=BLOB):
    return client.post("/send", json={"recipient": recipient, "sender_fingerprint": sender, "encrypted_blob": blob, "signature": "1:sig"})


def standings(db):
    """Six senders, one per standing, each with its own recipient so one case can't change another's queue."""
    cases = {}
    for name in ("allowed", "blocked_by_owner", "blocked_the_owner", "removed", "unknown_recipient", "queue_full"):
        owner, sender = fp(), fp()
        if name != "unknown_recipient":
            register(db, owner)
        register(db, sender)
        if name in ("allowed", "blocked_by_owner", "blocked_the_owner", "queue_full"):
            allow(db, owner, sender)
        if name == "blocked_by_owner":
            block(db, owner, sender)
        if name == "blocked_the_owner":
            block(db, sender, owner)
        if name == "queue_full":
            for _ in range(satellite.MAILBOX_BYTES_CAP // len(BLOB)):  # full by BYTES, from other senders
                db.execute("INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)",
                           (owner, fp(), BLOB, satellite.now_iso()))
            db.commit()
        cases[name] = (owner, sender)
    return cases


def test_every_standing_gets_the_same_status_and_bytes(world):
    client, db = world
    got = {name: (r.status_code, r.content) for name, (o, s) in standings(db).items() for r in [send(client, o, s)]}
    assert set(got.values()) == {(200, b'{"status":"queued"}')}, got


def test_every_standing_gets_the_same_headers(world):
    """Headers too. Only the date may differ between two replies."""
    client, db = world
    heads = {name: tuple(sorted((k.lower(), v) for k, v in r.headers.items() if k.lower() != "date"))
             for name, (o, s) in standings(db).items() for r in [send(client, o, s)]}
    assert len(set(heads.values())) == 1, heads


def test_the_per_identity_rate_limit_still_answers_429(world, monkeypatch):
    """The sender's own limit keeps its own answer: it says nothing about the recipient."""
    client, db = world
    monkeypatch.setattr(satellite, "check_identity_send_rate", REAL_RATE)
    monkeypatch.setattr(satellite, "MAILBOX_BYTES_CAP", 1000 * len(BLOB))   # the queue cap must not be what answers here
    o, s = standings(db)["allowed"]
    codes = [send(client, o, s).status_code for _ in range(12)]
    assert codes[:10] == [200] * 10 and 429 in codes[10:], codes


def test_no_client_code_reads_an_id_or_a_count_from_send():
    """A source pin: nothing in the app reads a message id from a relay reply (the reply no longer has one). The relay
    clients live under src/lib/satellite; the whole app tree is scanned so a new caller can't slip past."""
    root = HERE.parent.parent
    client = sorted((root / "src" / "lib" / "satellite").glob("*.ts"))
    assert client, "no relay client files found: the pin would pass vacuously"
    files = [f for d in ("src", "app", "scripts") for f in (root / d).rglob("*.ts*") if ".test." not in f.name]
    assert len(files) > len(client)
    for f in files:
        assert not re.search(r"message_id\b", f.read_text(errors="replace")), f.relative_to(root)


def test_no_message_id_and_no_pending_count_in_any_send_reply(world):
    client, db = world
    for name, (o, s) in standings(db).items():
        body = send(client, o, s).json()
        assert body == {"status": "queued"}, (name, body)
    src = ast.get_source_segment((HERE / "satellite.py").read_text(), next(
        n for n in ast.walk(ast.parse((HERE / "satellite.py").read_text())) if isinstance(n, ast.AsyncFunctionDef) and n.name == "send_message"))
    assert '"pending"' not in src and "message_id" not in src and "lastrowid" not in src


def test_only_the_allowed_sender_reaches_the_queue(world):
    client, db = world
    cases = standings(db)
    before = {name: db.execute("SELECT COUNT(*) FROM messages WHERE recipient = ?", (o,)).fetchone()[0] for name, (o, s) in cases.items()}
    for o, s in cases.values():
        send(client, o, s)
    after = {name: db.execute("SELECT COUNT(*) FROM messages WHERE recipient = ?", (o,)).fetchone()[0] for name, (o, s) in cases.items()}
    assert {n: after[n] - before[n] for n in cases} == {n: (1 if n == "allowed" else 0) for n in cases}
    sunk = {r[0] for r in db.execute("SELECT recipient FROM send_sink")}
    assert sunk == {o for n, (o, s) in cases.items() if n != "allowed"}


def test_the_same_statements_run_on_every_path(world, monkeypatch):
    """Equal work: the SQL each path runs is the same sequence; only the INSERT's table differs (messages vs send_sink)."""
    client, db = world
    cases = standings(db)
    real_get_db, seen = satellite.get_db, []

    def traced():
        conn = real_get_db()
        def norm(sql):   # the trace shows bound values: compare the statement shapes, not the fingerprints or times in them
            sql = re.sub(r"'[^']*'", "?", " ".join(sql.split()))
            return re.sub(r"\bINSERT INTO (messages|send_sink)\b", "INSERT INTO <T>", re.sub(r"\b\d+\b", "?", sql))
        conn.set_trace_callback(lambda sql: seen.append(norm(sql)))
        return conn
    monkeypatch.setattr(satellite, "get_db", traced)
    runs = {}
    for name, (o, s) in cases.items():
        seen.clear()
        assert send(client, o, s).status_code == 200
        runs[name] = list(seen)
    assert runs["allowed"], "the trace saw nothing: the check would pass vacuously"
    for name, stmts in runs.items():
        assert stmts == runs["allowed"], (name, stmts, runs["allowed"])


def test_plaintext_gets_the_same_400_whatever_the_standing(world):
    client, db = world
    got = {name: (r.status_code, r.content) for name, (o, s) in standings(db).items()
           for r in [send(client, o, s, "hello this is plain readable text")]}
    assert len(set(got.values())) == 1 and next(iter(got.values()))[0] == 400, got


def test_old_sink_rows_are_purged_by_the_next_send(world):
    client, db = world
    old = (datetime.now(timezone.utc) - timedelta(seconds=satellite.SEND_SINK_TTL_SECONDS + 60)).isoformat()
    db.execute("INSERT INTO send_sink (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)", (fp(), fp(), BLOB, old))
    db.commit()
    o, s = standings(db)["removed"]
    send(client, o, s)
    assert db.execute("SELECT COUNT(*) FROM send_sink WHERE created_at = ?", (old,)).fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM send_sink").fetchone()[0] == 1


# ── Road 2: /contact-card/store said 403 "Cannot share with blocked identity" (either side) and
# 404 "Identity ... not registered" for the recipient. Same fix shape: one reply, the same work, a sink.

def store_card(client, owner, recipient):
    return client.post("/contact-card/store", json={"owner_fingerprint": owner, "recipient_fingerprint": recipient,
                                                     "encrypted_card": BLOB, "signature": "1:sig"})


def card_standings(db):
    cases = {}
    for name in ("normal", "recipient_blocked_owner", "owner_blocked_recipient", "unknown_recipient"):
        owner, recipient = fp(), fp()
        register(db, owner)
        if name != "unknown_recipient":
            register(db, recipient)
        if name == "recipient_blocked_owner":
            block(db, recipient, owner)
        if name == "owner_blocked_recipient":
            block(db, owner, recipient)
        cases[name] = (owner, recipient)
    return cases


def test_card_store_gives_every_standing_the_same_reply_and_headers(world):
    client, db = world
    replies = {name: store_card(client, o, r) for name, (o, r) in card_standings(db).items()}
    shapes = {n: (r.status_code, tuple(sorted(r.json())), r.json()["status"]) for n, r in replies.items()}
    assert set(shapes.values()) == {(200, ("status", "updated_at"), "stored")}, shapes
    for r in replies.values():
        datetime.fromisoformat(r.json()["updated_at"])
    heads = {n: tuple(sorted((k.lower(), v) for k, v in r.headers.items() if k.lower() != "date")) for n, r in replies.items()}
    assert len(set(heads.values())) == 1, heads


def test_card_store_reaches_the_recipient_only_when_it_may(world):
    client, db = world
    cases = card_standings(db)
    for o, r in cases.values():
        store_card(client, o, r)
    got = {n: (db.execute("SELECT COUNT(*) FROM contact_cards WHERE recipient_fingerprint = ?", (r,)).fetchone()[0],
               db.execute("SELECT COUNT(*) FROM messages WHERE recipient = ?", (r,)).fetchone()[0],
               db.execute("SELECT COUNT(*) FROM card_sink WHERE recipient_fingerprint = ?", (r,)).fetchone()[0])
           for n, (o, r) in cases.items()}
    assert got == {n: ((1, 1, 0) if n == "normal" else (0, 0, 1)) for n in cases}, got


def test_card_store_runs_the_same_statements_on_every_path(world, monkeypatch):
    client, db = world
    cases = card_standings(db)
    real_get_db, seen = satellite.get_db, []

    def traced():
        conn = real_get_db()
        def norm(sql):
            sql = re.sub(r"'[^']*'", "?", " ".join(sql.split()))
            sql = re.sub(r"\bINSERT INTO (contact_cards|card_sink)\b", "INSERT INTO <C>", sql)
            return re.sub(r"\bINSERT INTO (messages|send_sink)\b", "INSERT INTO <T>", re.sub(r"\b\d+\b", "?", sql))
        conn.set_trace_callback(lambda sql: seen.append(norm(sql)))
        return conn
    monkeypatch.setattr(satellite, "get_db", traced)
    runs = {}
    for name, (o, r) in cases.items():
        seen.clear()
        assert store_card(client, o, r).status_code == 200
        runs[name] = list(seen)
    assert runs["normal"], "the trace saw nothing: the check would pass vacuously"
    for name, stmts in runs.items():
        assert stmts == runs["normal"], (name, stmts, runs["normal"])


# ── Road 3: revoking a card answered 404 "Contact card
# not found" when the card had been sunk (blocked either way, unknown recipient). Now both tables are cleared, one answer.

def revoke_card(client, owner, recipient):
    return client.delete(f"/contact-card/{owner}/{recipient}", params={"signature": "1:sig"})


def test_revoke_after_store_is_the_same_for_every_standing(world):
    client, db = world
    out = {}
    for name, (o, r) in card_standings(db).items():
        assert store_card(client, o, r).status_code == 200
        rv = revoke_card(client, o, r)
        out[name] = (rv.status_code, rv.content)
    assert set(out.values()) == {(200, b'{"status":"revoked"}')}, out


def test_revoke_clears_both_tables_and_a_never_stored_card_answers_the_same(world):
    client, db = world
    cases = card_standings(db)
    for o, r in cases.values():
        store_card(client, o, r)
        revoke_card(client, o, r)
    left = db.execute("SELECT (SELECT COUNT(*) FROM contact_cards) + (SELECT COUNT(*) FROM card_sink)").fetchone()[0]
    assert left == 0, left
    o, r = fp(), fp()
    register(db, o, r)
    rv = revoke_card(client, o, r)
    assert (rv.status_code, rv.content) == (200, b'{"status":"revoked"}')


def test_revoke_runs_the_same_statements_on_every_path(world, monkeypatch):
    client, db = world
    cases = card_standings(db)
    for o, r in cases.values():
        store_card(client, o, r)
    real_get_db, seen = satellite.get_db, []

    def traced():
        conn = real_get_db()
        conn.set_trace_callback(lambda sql: seen.append(re.sub(r"\b\d+\b", "?", re.sub(r"'[^']*'", "?", " ".join(sql.split())))))
        return conn
    monkeypatch.setattr(satellite, "get_db", traced)
    runs = {}
    for name, (o, r) in cases.items():
        seen.clear()
        assert revoke_card(client, o, r).status_code == 200
        runs[name] = list(seen)
    assert runs["normal"], "the trace saw nothing: the check would pass vacuously"
    for name, stmts in runs.items():
        assert stmts == runs["normal"], (name, stmts, runs["normal"])


# ── Road 4: GET /msg/status/{id} answered the SENDER (200 + retrieved state) and 403 "Not your message" to
# others: a cut sender could scan for its message, and "retrieved" told the sender when the recipient was online.

def status(client, message_id, who):
    return client.get(f"/msg/status/{message_id}", params={"fingerprint": who}, headers={"X-Signature": "1:sig"})


def test_message_status_answers_only_the_recipient(world):
    client, db = world
    owner, sender, stranger = fp(), fp(), fp()
    register(db, owner, sender, stranger)
    allow(db, owner, sender)
    assert send(client, owner, sender).status_code == 200
    mid = db.execute("SELECT MAX(id) FROM messages WHERE recipient = ?", (owner,)).fetchone()[0]
    assert mid is not None
    mine = status(client, mid, owner)
    assert mine.status_code == 200 and mine.json()["status"] == "queued", mine.text
    missing = status(client, mid + 10_000, sender)
    for who in (sender, stranger):
        r = status(client, mid, who)
        assert (r.status_code, r.content) == (missing.status_code, missing.content) == (404, missing.content), (who == sender, r.text)
