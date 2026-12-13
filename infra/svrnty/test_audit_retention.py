"""The relay keeps its audit log for a fixed window, deletes old lines that named another person, and drops a handshake once it is done.
Run from infra/svrnty:  python3 -m pytest -q test_audit_retention.py

T1  rows just past the window go, rows just inside stay (both sides of the cutoff, several timestamp spellings).
T2  every OLD line format that named someone is deleted at any age; the current lines of the same events stay.
T3  an event outside the list is never touched by the naming rule, whatever its details say.
T4  a handshake that reaches its final step leaves no row; the answer still reports the final state.
T5  the sweep deletes completed handshakes already stored and keeps unfinished ones (idle deletion is off).
T6  the cleanup's own line carries counts only.
Every test uses a temp data dir (SATELLITE_DATA set before import)."""
import os
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone

os.environ["SATELLITE_DATA"] = tempfile.mkdtemp(prefix="satellite-audit-retention-test-")
os.environ.setdefault("SATELLITE_MODE", "full")
os.environ.pop("SATELLITE_CLEANUP_INTERVAL_S", None)

import pytest  # noqa: E402
import satellite  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

assert str(satellite.DB_PATH).startswith(os.environ["SATELLITE_DATA"]), "refusing: DB not isolated"
satellite.init_db()
satellite.init_handshake_table()

NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)
FP_A = "a" * 64
FP_B = "b" * 64

# The line formats that named the other person before the audit fix (event, details).
OLD_NAMING = [
    ("allowed_added", f"sender={FP_B[:16]}..."),
    ("mutual_contact", f"mutual with {FP_B[:16]}..."),
    ("allowed_removed", f"sender={FP_B[:16]}..."),
    ("plaintext_rejected", f"from={FP_B}"),
    ("message_queued", f"from={FP_B}, id=42"),
    ("handshake_initiated", f"target={FP_B},id=7"),
    ("handshake_hello_response", "id=7"),
    ("handshake_verify", "id=7"),
    ("handshake_trust_established", "id=7"),
    ("block", f"blocked={FP_B[:16]}..."),
    ("unblock", f"unblocked={FP_B[:16]}..."),
    ("contact_card_stored", f"recipient={FP_B[:16]}..."),
    ("contact_card_revoked", f"recipient={FP_B[:16]}..."),
    ("group_created", "group=g-123,members=3"),
    ("group_plaintext_rejected", "group=g-123"),
    ("group_message", "group=g-123,seq=9"),
    ("psi_completed", "session=s-1"),
    ("psi_cancelled", "session=s-1"),
    # Older code (from the history of every audit() call site, not only the audit fix):
    ("psi_initiated", f"session=s-2,responder={FP_B[:16]}...,set_size=4"),
    ("psi_responded", "session=s-2,set_size=4"),
    ("trust_committed", "hash=0123456789abcdef..."),
    ("trust_matched", "hash=0123456789abcdef..."),
    ("trust_matched", f"mutual with {FP_B}"),
    ("trust_revoked", "hash=0123456789abcdef...,was_matched=1"),
    ("delegation_issued", f"principal={FP_B[:16]}, caps=['send']"),
    ("delegation_revoked", "cert=0123456789abcdef"),
]
# The same events as written today: no other party, no join key.
CURRENT = [(e, None) for e, _ in dict(OLD_NAMING).items() if e not in ("group_created", "group_message")] + [
    ("group_created", "members=3"),
    ("group_message", "seq=9"),
]


def _db():
    return sqlite3.connect(str(satellite.DB_PATH))


def _reset(db):
    db.execute("DELETE FROM audit_log")
    db.execute("DELETE FROM handshakes")
    db.commit()


def _add(db, event, details, age_s, ts_style="iso"):
    t = NOW - timedelta(seconds=age_s)
    ts = {"iso": t.isoformat(), "z": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "space": t.strftime("%Y-%m-%d %H:%M:%S")}[ts_style]
    return db.execute("INSERT INTO audit_log (event, fingerprint, details, timestamp) VALUES (?, ?, ?, ?)",
                      (event, FP_A, details, ts)).lastrowid


def _ids(db):
    return {r[0] for r in db.execute("SELECT id FROM audit_log")}


def _purge(db):
    out = satellite._purge_audit(db, now=NOW)
    db.commit()
    return out


WINDOW = getattr(satellite, "AUDIT_RETENTION_DAYS", 30) * 86400


def test_window_is_thirty_days_and_a_constant():
    assert satellite.AUDIT_RETENTION_DAYS == 30
    assert not any("AUDIT_RETENTION" in k for k in os.environ)


@pytest.mark.parametrize("style", ["iso", "z", "space"])
def test_t1_cutoff_both_sides(style):
    db = _db(); _reset(db)
    old = _add(db, "login", None, WINDOW + 60, style)
    new = _add(db, "login", None, WINDOW - 60, style)
    db.commit()
    counts = _purge(db)
    assert old not in _ids(db) and new in _ids(db)
    assert counts["audit"] == 1
    db.close()


def test_t2_old_naming_lines_go_at_any_age_current_lines_stay():
    db = _db(); _reset(db)
    old_ids = {_add(db, e, d, 3600) for e, d in OLD_NAMING}
    cur_ids = {_add(db, e, d, 3600) for e, d in CURRENT}
    db.commit()
    counts = _purge(db)
    left = _ids(db)
    assert old_ids.isdisjoint(left), sorted(old_ids & left)
    assert cur_ids <= left, sorted(cur_ids - left)
    assert counts["audit_naming"] == len(OLD_NAMING)
    db.close()


@pytest.mark.parametrize("event,details", [
    ("login", f"from={FP_B}"), ("cleanup", f"from={FP_B}"), ("ttl_cleanup", f"from={FP_B}"),
    ("migration_trust_to_allowed", f"from={FP_B}"),
    # Same event and old format but a different CASE: matching is exact, so these are other events / other text.
    ("Handshake_initiated", f"target={FP_B},id=7"), ("BLOCK", f"blocked={FP_B[:16]}..."), ("block", f"Blocked={FP_B[:16]}..."),
])
def test_t3_other_events_never_touched_by_the_naming_rule(event, details):
    db = _db(); _reset(db)
    i = _add(db, event, details, 3600)
    db.commit()
    _purge(db)
    assert i in _ids(db)
    db.close()


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(satellite, "verify_request_signature", lambda *a, **k: True)
    monkeypatch.setattr(satellite._rate_limiter, "check", lambda ip, path: (True, 999))
    db = _db(); _reset(db)
    for f in (FP_A, FP_B):
        db.execute("INSERT OR IGNORE INTO identities (fingerprint, public_key, registered_at) VALUES (?, ?, ?)",
                   (f, "00" * 32, satellite.now_iso()))
    db.commit(); db.close()
    return TestClient(satellite.app)


def _respond(client, hid, who):
    r = client.post("/handshake/respond", json={"handshake_id": hid, "responder_fingerprint": who,
                                               "response_message": "", "signature": "1:sig"})
    assert r.status_code == 200, r.text
    return r.json()


def test_t4_done_handshake_leaves_no_row(client):
    r = client.post("/handshake/initiate", json={"initiator_fingerprint": FP_A, "target_fingerprint": FP_B,
                                                "hello_message": "", "signature": "1:sig"})
    assert r.status_code == 200, r.text
    hid = r.json()["handshake_id"]
    assert _respond(client, hid, FP_B)["status"] == "hello_response_sent"
    assert _respond(client, hid, FP_A)["status"] == "verify_sent"
    db = _db()
    assert db.execute("SELECT count(*) FROM handshakes WHERE id = ?", (hid,)).fetchone()[0] == 1  # unfinished: kept
    db.close()
    last = _respond(client, hid, FP_B)
    assert last["status"] == "trust_established" and last["step"] == "TRUST_ESTABLISHED"
    db = _db()
    assert db.execute("SELECT count(*) FROM handshakes WHERE id = ?", (hid,)).fetchone()[0] == 0
    db.close()


def test_t5_sweep_drops_done_rows_keeps_unfinished():
    db = _db(); _reset(db)
    old = (NOW - timedelta(days=400)).isoformat()
    rows = {}
    for state in ("trust_established", "hello_sent", "hello_response_sent", "verify_sent"):
        rows[state] = db.execute("INSERT INTO handshakes (initiator, target, state, messages, created_at, updated_at) "
                                 "VALUES (?, ?, ?, '[]', ?, ?)", (FP_A, FP_B, state, old, old)).lastrowid
    db.commit()
    assert satellite.HANDSHAKE_IDLE_DELETE is False
    counts = _purge(db)
    left = {r[0] for r in db.execute("SELECT state FROM handshakes")}
    assert left == {"hello_sent", "hello_response_sent", "verify_sent"}
    assert counts["handshakes"] == 1
    db.close()


def test_t6_cleanup_line_counts_only():
    db = _db(); _reset(db)
    _add(db, "login", None, WINDOW + 60)
    _add(db, "block", f"blocked={FP_B[:16]}...", 60)
    db.commit()
    satellite._purge_retained(db, now=NOW)
    db.commit()
    rows = db.execute("SELECT fingerprint, details FROM audit_log WHERE event = 'cleanup'").fetchall()
    assert len(rows) == 1
    fp, details = rows[0]
    assert fp is None
    assert "audit=1" in details and "audit_naming=1" in details and "handshakes=0" in details
    assert FP_B[:8] not in details and FP_A[:8] not in details
    db.close()



def _file_blob():
    base = str(satellite.DB_PATH)
    return b"".join(open(base + x, "rb").read() for x in ("", "-wal") if os.path.exists(base + x))


@pytest.fixture()
def build_default_off(monkeypatch):
    """Simulate a SQLite build whose secure_delete default is OFF (some builds default it ON, which would hide a missing
    setting): every new connection starts OFF, so only the code's own PRAGMA in get_db() can protect the bytes."""
    real = sqlite3.connect
    def connect(*a, **k):
        c = real(*a, **k)
        c.execute("PRAGMA secure_delete=OFF")
        return c
    monkeypatch.setattr(satellite.sqlite3, "connect", connect)


def test_t7c_get_db_sets_secure_delete_on_not_fast(build_default_off):
    """A mutant this pin closes: secure_delete=FAST passes the byte tests (small rows get zeroed anyway) but may leave freelist and
    overflow pages unwiped. Pin the mode itself: ON reads 1, FAST reads 2, OFF reads 0."""
    db = satellite.get_db()
    try:
        assert db.execute("PRAGMA secure_delete").fetchone()[0] == 1
    finally:
        db.close()


def _long(marker):
    # long and repeated, so a short row written afterwards can't overwrite every copy by reusing the freed space
    return (marker + "-") * 60


def test_t7_deleted_line_bytes_leave_the_file(build_default_off):
    """A purged audit line's text is not in the database or WAL file after the cleanup commits and checkpoints.
    The files are read BEFORE the connection closes (closing the last connection checkpoints by itself)."""
    marker = "zq" + os.urandom(8).hex() + "qz"
    db = satellite.get_db(); _reset(db)
    db.execute("INSERT INTO audit_log (event, fingerprint, details, timestamp) VALUES (?, ?, ?, ?)",
               ("allowed_added", FP_A, "sender=" + _long(marker), (NOW - timedelta(hours=1)).isoformat()))
    db.commit()
    assert marker.encode() in _file_blob()   # control: the line is in the files before the purge
    satellite._purge_retained(db, now=NOW)
    db.commit()
    satellite._checkpoint_after_purge(db)
    blob = _file_blob()
    db.close()
    assert marker.encode() not in blob


def test_t7b_purged_message_bytes_leave_the_file(build_default_off):
    """The message purge runs BEFORE the audit purge, on the same connection: its rows (sender, recipient) are zeroed too."""
    marker = "zq" + os.urandom(8).hex() + "qz"
    db = satellite.get_db()
    db.execute("PRAGMA foreign_keys=OFF")
    old = (NOW - timedelta(days=satellite.RETENTION_DAYS + 5)).isoformat()
    db.execute("INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at, retrieved, retrieved_at) "
               "VALUES (?, ?, 'blob', ?, 1, ?)", ("r", _long(marker), old, old))
    db.commit()
    assert marker.encode() in _file_blob()
    deleted, _ = satellite._purge_retained(db, now=NOW)
    db.commit()
    satellite._checkpoint_after_purge(db)
    blob = _file_blob()
    db.close()
    assert deleted >= 1 and marker.encode() not in blob


def test_t4b_finished_handshake_bytes_leave_the_file(client, build_default_off):
    """A finished handshake is deleted on the request's own connection; after a checkpoint its payloads are gone."""
    marker = "zq" + os.urandom(8).hex() + "qz"
    r = client.post("/handshake/initiate", json={"initiator_fingerprint": FP_A, "target_fingerprint": FP_B,
                                                "hello_message": _long(marker), "signature": "1:sig"})
    assert r.status_code == 200, r.text
    hid = r.json()["handshake_id"]
    assert marker.encode() in _file_blob()   # control: the payload is in the files while the handshake is open
    for who in (FP_B, FP_A, FP_B):
        _respond(client, hid, who)
    db = satellite.get_db()
    satellite._checkpoint_after_purge(db)
    blob = _file_blob()
    db.close()
    assert marker.encode() not in blob
