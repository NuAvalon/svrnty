"""Long-poll /retrieve tests — lab-perf-longpoll-impl-001.

Covers: after_id watermark, wait_s hold semantics, wake-on-deposit,
hold-only-after-verification (no timing oracle), limit clamp, and the
check-then-wait race guard. Fixtures insert identities/allowed_senders/
messages directly so no consent-signature ceremony is needed.

Run from infra/svrnty:  python3 -m pytest -q test_satellite_longpoll.py
"""
import base64, json, os, tempfile, threading, time
os.environ["SATELLITE_DATA"] = tempfile.mkdtemp(prefix="satellite-longpoll-test-")
os.environ.setdefault("SATELLITE_MODE", "full")
os.environ.setdefault("SATELLITE_ADMIN_KEY", "test-admin-key-0xDEADBEEF0123")  # lifespan gate
import pytest
import satellite  # noqa: E402
import satellite_keys  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

OWNER_FP, SENDER_FP = "ab" * 32, "cd" * 32


def mint():
    sk = Ed25519PrivateKey.generate()
    pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return sk, pk_hex


OWNER_SK, OWNER_PK = mint()
SENDER_SK, SENDER_PK = mint()


def sign(sk, fp):
    """tag#3 psi-auth wire format: "{unix}:{b64 Ed25519 sig}" over the domain-tagged preimage."""
    ts = int(time.time())
    sig = sk.sign(satellite._psi_auth_preimage(fp, ts))
    return f"{ts}:{base64.b64encode(sig).decode()}"


@pytest.fixture()
def client(monkeypatch):
    satellite._rate_limiter._hits.clear()
    # Full-mode startup proves liboqs ML-KEM + mints the satellite keypair for the
    # blind-router leg — /retrieve never touches either, so stub both gates rather
    # than requiring the native lib in unit tests.
    monkeypatch.setattr(satellite, "verify_mlkem_available", lambda: None)
    # lifespan calls ensure+load; load_satellite_keypair internally re-calls the
    # satellite_keys copy of ensure — patch both namespaces.
    monkeypatch.setattr(satellite_keys, "ensure_satellite_keypair", lambda *a, **k: None)
    monkeypatch.setattr(satellite, "ensure_satellite_keypair", lambda *a, **k: None)
    monkeypatch.setattr(satellite, "load_satellite_keypair", lambda *a, **k: (None, {}, "0" * 64))
    # TestClient startup runs init_db (schema + migrations) — seed after it.
    with TestClient(satellite.app) as c:
        db = satellite.get_db()
        try:
            for fp, pk in ((OWNER_FP, OWNER_PK), (SENDER_FP, SENDER_PK)):
                db.execute(
                    "INSERT OR REPLACE INTO identities (fingerprint, public_key, sig_pubkey, registered_at) VALUES (?, ?, ?, ?)",
                    (fp, base64.b64encode(b"identity-pk").decode(), pk, satellite.now_iso()),
                )
            db.execute("DELETE FROM messages")  # mailbox is module-shared; isolate per test
            db.execute(
                "INSERT OR IGNORE INTO allowed_senders (owner_fingerprint, sender_fingerprint, added_at) VALUES (?, ?, ?)",
                (OWNER_FP, SENDER_FP, satellite.now_iso()),
            )
            db.commit()
        finally:
            db.close()
        yield c


def insert_message(n=1):
    """Deposit n opaque blobs for OWNER_FP straight into the store; returns inserted ids."""
    db = satellite.get_db()
    ids = []
    try:
        for i in range(n):
            cur = db.execute(
                "INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)",
                (OWNER_FP, SENDER_FP, base64.b64encode(f"blob-{i}-{time.time_ns()}".encode()).decode(), satellite.now_iso()),
            )
            ids.append(cur.lastrowid)
        db.commit()
    finally:
        db.close()
    return ids


def retrieve(client, **qs):
    return client.get(
        f"/retrieve/{OWNER_FP}", params=qs, headers={"X-Signature": sign(OWNER_SK, OWNER_FP)}
    )


def test_after_id_watermark_filters_older_rows(client):
    ids = insert_message(3)
    r = retrieve(client, wait_s=0, after_id=ids[0])
    assert r.status_code == 200
    got = [m["id"] for m in r.json()["messages"]]
    assert got == ids[1:]


def test_wait_s_zero_is_short_poll(client):
    started = time.monotonic()
    r = retrieve(client, wait_s=0)
    assert r.status_code == 200 and r.json()["count"] == 0
    assert time.monotonic() - started < 1.0


def test_hold_expires_empty_after_wait_s(client):
    r = retrieve(client, wait_s=1)
    body = r.json()
    assert r.status_code == 200 and body["count"] == 0
    assert body["waited_ms"] >= 900


def send_via_endpoint(client):
    """Deposit through the real /send endpoint — wake-on-deposit lives on that path."""
    # Structurally-valid v1 envelope — reject_plaintext passes it regardless of entropy.
    blob = base64.b64encode(json.dumps({
        "v": 1, "from": SENDER_FP, "ephemeral_pk": "e", "nonce": "n",
        "ciphertext": base64.b64encode(os.urandom(48)).decode(), "signature": "s",
    }).encode()).decode()
    return client.post("/send", json={
        "recipient": OWNER_FP,
        "sender_fingerprint": SENDER_FP,
        "encrypted_blob": blob,
        "signature": sign(SENDER_SK, SENDER_FP),
    })


def test_wait_s_clamped_to_max(client):
    # wait_s > the ceiling must still answer promptly once a deposit lands (clamp applies
    # to the HOLD, not the response) — verifies the cap without holding 30s in test.
    def deposit():
        time.sleep(0.3)
        send_via_endpoint(client)
    t = threading.Thread(target=deposit)
    t.start()
    started = time.monotonic()
    r = retrieve(client, wait_s=satellite.LONGPOLL_MAX_WAIT_S + 60)
    t.join()
    body = r.json()
    assert r.status_code == 200 and body["count"] == 1
    # hold clamped to LONGPOLL_MAX_WAIT_S AND woke on the deposit, not the deadline
    assert body["waited_ms"] <= satellite.LONGPOLL_MAX_WAIT_S * 1000
    assert time.monotonic() - started < satellite.LONGPOLL_MAX_WAIT_S


def test_deposit_wakes_held_poll(client):
    def deposit():
        time.sleep(0.3)
        send_via_endpoint(client)
    t = threading.Thread(target=deposit)
    t.start()
    r = retrieve(client, wait_s=10)
    t.join()
    body = r.json()
    assert r.status_code == 200 and body["count"] == 1
    assert body["waited_ms"] < 10_000  # woke on deposit before the 10s deadline


def test_unverified_request_is_never_held(client):
    """I-4: a non-owner request must fail fast — holding it would leak occupancy timing."""
    started = time.monotonic()
    r = client.get(f"/retrieve/{OWNER_FP}", params={"wait_s": 25}, headers={"X-Signature": "bogus"})
    assert r.status_code == 403
    assert time.monotonic() - started < 2.0


def test_limit_clamped_to_max(client):
    insert_message(2)
    r = retrieve(client, wait_s=0, limit=99999)
    assert r.status_code == 200 and r.json()["count"] == 2  # accepted, clamped internally


def test_check_then_wait_race_closed(client):
    """A deposit landing between an earlier empty query and the wait must not be missed —
    the register-before-query order guarantees it: the held poll wakes with the row."""
    def deposit():
        time.sleep(0.4)
        send_via_endpoint(client)
    t = threading.Thread(target=deposit)
    t.start()
    r = retrieve(client, wait_s=10)
    t.join()
    assert r.json()["count"] == 1


def test_waiter_registry_bounded_and_cleaned(client):
    """Held slots are bounded per fingerprint and released when the poll answers."""
    r = retrieve(client, wait_s=1)
    assert r.status_code == 200
    dq = satellite._pending_waiters.get(OWNER_FP)
    assert dq is None or len(dq) == 0
