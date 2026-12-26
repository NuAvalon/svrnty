"""POST /send/batch pins: one signature, one nonce, one rate hit, one transaction, one byte-identical
SEND_ACK — and every failure mode refuses the WHOLE batch before a single recipient standing is read.

Run (from infra/svrnty): PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest test_send_batch.py -q
"""
import asyncio
import base64
import inspect
import os
import secrets
import sqlite3
import tempfile
import time

os.environ["SATELLITE_DATA"] = tempfile.mkdtemp(prefix="satellite-batch-test-")
os.environ.setdefault("SATELLITE_MODE", "full")

import pytest
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import satellite  # noqa: E402

BLOB = base64.b64encode(bytes(__import__("random").Random(7).sample(range(256), 256))).decode()
BLOB_LEN = len(BLOB.encode("utf-8"))
# base64 of readable ASCII, well over the 89-byte floor, low entropy: reject_plaintext must hate it
PLAIN = base64.b64encode(b"hello there, this is totally readable plaintext padding padding padding padding!" * 2).decode()


def fp() -> str:
    return secrets.token_hex(32)


@pytest.fixture()
def world(monkeypatch):
    satellite._rate_limiter._hits.clear()
    satellite._identity_send_hits.clear()
    satellite.init_db()
    satellite.init_block_table()
    db = sqlite3.connect(str(satellite.DB_PATH))
    have = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    for t in ("messages", "send_sink", "allowed_senders", "blocks", "audit_log", "batch_nonces"):
        if t in have:
            db.execute(f"DELETE FROM {t}")
    db.commit()
    yield TestClient(satellite.app), db
    db.close()


def make_sender(db):
    """A real ed25519 identity: public_key base64 + bound sig_pubkey hex, exactly like a registered sender."""
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    fprint = fp()
    db.execute("INSERT OR IGNORE INTO identities (fingerprint, public_key, sig_pubkey, registered_at) VALUES (?, ?, ?, ?)",
               (fprint, base64.b64encode(pk).decode(), pk.hex(), satellite.now_iso()))
    db.commit()
    return fprint, sk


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


def batch_sig(sk, sender_fp, ts, nonce_bytes, pairs):
    digest = satellite.batch_items_digest(pairs)
    pre = satellite.send_batch_preimage(sender_fp, ts, nonce_bytes, len(pairs), digest)
    return base64.b64encode(sk.sign(pre)).decode()


def post_batch(client, sender_fp, pairs, sk=None, ts=None, nonce=None, sig=None):
    ts = int(time.time()) if ts is None else ts
    nonce = secrets.token_bytes(16) if nonce is None else nonce
    if sig is None:
        sig = batch_sig(sk, sender_fp, ts, nonce, pairs)
    items = [{"recipient": r, "encrypted_blob": b} for r, b in pairs]
    return client.post("/send/batch", json={
        "sender_fingerprint": sender_fp, "signature": sig, "ts": ts, "nonce": nonce.hex(), "items": items,
    })


def rows(db, table):
    return db.execute(f"SELECT recipient, sender_fingerprint, encrypted_blob FROM {table}").fetchall()


# ── 1. one call, N rows, every counter moves by exactly one ──

def test_n_recipients_n_rows_and_every_counter_moves_by_one(world):
    client, db = world
    sender, sk = make_sender(db)
    recips = [fp() for _ in range(5)]
    register(db, *recips)
    for r in recips:
        allow(db, r, sender)
    pairs = [(r, BLOB) for r in recips]
    resp = post_batch(client, sender, pairs, sk)
    assert resp.status_code == 200 and resp.json() == {"status": "queued"}
    got = rows(db, "messages")
    assert len(got) == 5 and {g[0] for g in got} == set(recips)
    assert rows(db, "send_sink") == []
    # per-identity counter: exactly ONE hit for the whole batch
    assert len(satellite._identity_send_hits[sender]) == 1
    # per-IP counters: /send/batch AND /send each moved by one
    hits = satellite._rate_limiter._hits
    assert len(hits) == 1
    ip_hits = next(iter(hits.values()))
    assert len(ip_hits["/send/batch"]) == 1 and len(ip_hits["/send"]) == 1


def test_batch_ip_limits_3_per_min_and_send_limit_counts_batches(world):
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    satellite._identity_send_hits.clear()  # isolate the IP dimension
    codes = []
    for _ in range(4):
        satellite._identity_send_hits.clear()  # keep the per-identity limit out of this pin
        codes.append(post_batch(client, sender, [(recip, BLOB)], sk).status_code)
    assert codes[:3] == [200, 200, 200] and codes[3] == 429, codes


def test_a_batch_consumes_one_send_ip_slot(world):
    """29 seeded /send hits + one batch = the 30th: the next plain /send is refused."""
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    satellite._identity_send_hits.clear()
    assert post_batch(client, sender, [(recip, BLOB)], sk).status_code == 200
    ip = next(iter(satellite._rate_limiter._hits))
    satellite._rate_limiter._hits.clear()
    satellite._rate_limiter._hits[ip]["/send"] = [time.time()] * 29
    satellite._identity_send_hits.clear()
    assert post_batch(client, sender, [(recip, BLOB)], sk).status_code == 200, "the batch takes the 30th send-slot"
    satellite._identity_send_hits.clear()
    r = client.post("/send", json={"recipient": recip, "sender_fingerprint": sender, "encrypted_blob": BLOB, "signature": "1:x"})
    assert r.status_code == 429, "the batch counted against the /send per-IP allowance"


# ── 2. mixed standings: same bytes, same headers, correct routing, one audit row ──

def test_mixed_batch_is_byte_identical_to_clean_batch_and_routes_correctly(world):
    client, db = world
    sender, sk = make_sender(db)
    # one recipient per standing
    allowed, blocked_by_owner, blocked_the_owner, removed, unknown, fullbox = fp(), fp(), fp(), fp(), fp(), fp()
    register(db, allowed, blocked_by_owner, blocked_the_owner, removed, fullbox)
    allow(db, allowed, sender)
    allow(db, blocked_by_owner, sender)
    block(db, blocked_by_owner, sender)          # the owner blocked the sender
    allow(db, blocked_the_owner, sender)
    block(db, sender, blocked_the_owner)         # the sender blocked the owner
    # 'removed' simply never allows the sender; 'unknown' is never registered; fullbox's queue is full
    monkeypatch_blob_cap = BLOB_LEN * 1  # exactly one blob fits, the second from this sender does not
    old_cap, old_share = satellite.MAILBOX_BYTES_CAP, satellite.SENDER_BYTES_SHARE
    try:
        satellite.SENDER_BYTES_SHARE = monkeypatch_blob_cap + 1  # first blob fits, nothing more
        satellite.MAILBOX_BYTES_CAP = monkeypatch_blob_cap + 1
        db.execute("INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)",
                   (fullbox, fp(), BLOB, satellite.now_iso()))
        db.commit()
        allow(db, fullbox, sender)
        pairs = [(allowed, BLOB), (blocked_by_owner, BLOB), (blocked_the_owner, BLOB), (removed, BLOB), (unknown, BLOB), (fullbox, BLOB)]
        before = db.execute("SELECT COUNT(*) FROM audit_log WHERE event = 'batch_queued'").fetchone()[0]
        mixed = post_batch(client, sender, pairs, sk)
        # a clean batch for comparison: one more allowed recipient, same everything
        clean_recip = fp()
        register(db, clean_recip)
        allow(db, clean_recip, sender)
        satellite.SENDER_BYTES_SHARE = 10 * BLOB_LEN
        satellite.MAILBOX_BYTES_CAP = 10 * BLOB_LEN
        clean = post_batch(client, sender, [(clean_recip, BLOB)], sk)
    finally:
        satellite.MAILBOX_BYTES_CAP, satellite.SENDER_BYTES_SHARE = old_cap, old_share
    assert mixed.status_code == 200 and clean.status_code == 200
    assert mixed.content == clean.content == b'{"status":"queued"}'
    # x-ratelimit-remaining tracks the sender's OWN budget (it ticks down per call, standing-independent); date the clock.
    h = lambda r: tuple(sorted((k.lower(), v) for k, v in r.headers.items() if k.lower() not in ("date", "x-ratelimit-remaining")))
    assert h(mixed) == h(clean), "identical headers, whatever the standings inside"
    # routing: only the allowed cell reached messages; the other five sank
    got = rows(db, "messages")
    assert sorted(g[0] for g in got if g[1] == sender) == sorted([allowed, clean_recip]), \
        "only the allowed cells reached messages — the mixed batch's five non-allowed standings did not"
    sunk = sorted(g[0] for g in rows(db, "send_sink") if g[1] == sender)
    assert sorted([blocked_by_owner, blocked_the_owner, removed, unknown, fullbox]) == sunk
    # exactly one batch_queued row per batch, naming nobody
    rows_a = db.execute("SELECT fingerprint, details FROM audit_log WHERE event = 'batch_queued'").fetchall()
    assert len(rows_a) - before >= 1
    assert all(r[0] is None and r[1] is None for r in rows_a), rows_a
    assert len(rows_a) - before == 2, "one audit row per batch, never per item"


# ── 3. whole-batch size rejections ──

def count_all(db):
    return (db.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
            db.execute("SELECT COUNT(*) FROM send_sink").fetchone()[0])


def test_2001_items_rejected_whole(world):
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    pairs = [(recip, BLOB)] * (satellite.MAX_BATCH_ITEMS + 1)
    r = post_batch(client, sender, pairs, sk)
    assert r.status_code == 413 and count_all(db) == (0, 0)


def test_one_item_over_8kb_rejects_the_whole_batch(world):
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    big = base64.b64encode(secrets.token_bytes(satellite.MAX_BATCH_BLOB_BYTES)).decode()  # 8192 raw -> >8192 in base64
    assert len(big.encode("utf-8")) > satellite.MAX_BATCH_BLOB_BYTES
    r = post_batch(client, sender, [(recip, BLOB), (recip, big)], sk)
    assert r.status_code == 413 and count_all(db) == (0, 0), "nothing inserted, not even the fine first item"


def test_empty_batch_is_400(world):
    client, db = world
    sender, sk = make_sender(db)
    r = post_batch(client, sender, [], sk)
    assert r.status_code == 400 and count_all(db) == (0, 0)


# ── 4. bad signature / plaintext: whole batch refused ──

def test_bad_signature_401_nothing_inserted(world):
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    r = post_batch(client, sender, [(recip, BLOB)], sk, sig=base64.b64encode(b"x" * 64).decode())
    assert r.status_code == 401 and count_all(db) == (0, 0)


def test_one_plaintext_item_400_nothing_inserted(world):
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    assert satellite.reject_plaintext(PLAIN) is not None, "the probe blob must actually trip the plaintext gate"
    r = post_batch(client, sender, [(recip, BLOB), (recip, PLAIN), (recip, BLOB)], sk)
    assert r.status_code == 400 and count_all(db) == (0, 0), "the plaintext is item 2 of 3: still nothing lands"


# ── 5. per-sender share holds across the batch, same recipient repeated ──

def test_sender_bytes_share_enforced_across_repeated_recipient_in_one_batch(world, monkeypatch):
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    monkeypatch.setattr(satellite, "MAILBOX_BYTES_CAP", 100 * BLOB_LEN)
    monkeypatch.setattr(satellite, "SENDER_BYTES_SHARE", 2 * BLOB_LEN + 1)  # exactly two blobs fit from this sender
    pairs = [(recip, BLOB)] * 5
    r = post_batch(client, sender, pairs, sk)
    assert r.status_code == 200
    assert len(rows(db, "messages")) == 2, "the first two fit inside the sender share"
    assert len(rows(db, "send_sink")) == 3, "the rest sink — inside ONE batch the cap sees earlier inserts"


# ── 6. content-length cap before the body is read (pure ASGI) ──

CAP = satellite.MAX_BATCH_BYTES
H = lambda **kv: [(k.replace("_", "-").encode(), str(v).encode()) for k, v in kv.items()]


def asgi_call(method, path, headers):
    calls, sent = [], []

    async def receive():
        calls.append(1)
        raise AssertionError("body was read")

    async def send(msg):
        sent.append(msg)

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method,
             "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"",
             "root_path": "", "headers": headers, "client": ("127.0.0.1", 1), "server": ("t", 80)}
    asyncio.run(satellite.app(scope, receive, send))
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    return status, len(calls)


def test_batch_body_allowed_unit_matrix():
    ok, bad = satellite.batch_body_allowed, lambda m, h: not satellite.batch_body_allowed(m, h)
    assert ok("POST", H(content_length=CAP)) and ok("POST", H(content_length=0))
    assert bad("POST", H(content_length=CAP + 1))
    assert bad("POST", []) and bad("POST", H(transfer_encoding="chunked"))
    assert bad("POST", [(b"content-length", b"10"), (b"content-length", b"10")])
    for junk in ("-1", "1e3", "0x10", "", "+5", "1 0"):
        assert bad("POST", [(b"content-length", junk.encode())]), junk
    assert ok("GET", []) and bad("GET", H(content_length=CAP + 1))


def test_over_16mib_refused_before_the_body_is_read(world):
    status, reads = asgi_call("POST", "/send/batch", H(content_length=CAP + 1, content_type="application/json"))
    assert status == 413 and reads == 0


def test_chunked_or_lengthless_batch_post_refused_unread(world):
    for headers in (H(transfer_encoding="chunked"), H(content_type="application/json")):
        status, reads = asgi_call("POST", "/send/batch", headers)
        assert status == 413 and reads == 0


# ── 7. source pins: one ack, never streamed, nothing per-item ──

def test_source_pins_no_streaming_no_per_item_fields(world):
    src = inspect.getsource(satellite.send_batch)
    assert "yield" not in src and "StreamingResponse" not in src and "flush" not in src
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    body = post_batch(client, sender, [(recip, BLOB)], sk).json()
    assert body == {"status": "queued"}
    for leaked in ("pending", "message_id", "count", "items", "delivered", "results"):
        assert leaked not in body


# ── 8. signature pins ──

def test_send_style_signature_is_refused(world, monkeypatch):
    """A signature over the /send psi-auth preimage can never authenticate a batch."""
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    ts = int(time.time())
    nonce = secrets.token_bytes(16)
    psi_style = base64.b64encode(sk.sign(f"svrnty-psi-auth:{sender}:{ts}".encode())).decode()
    r = post_batch(client, sender, [(recip, BLOB)], sk, ts=ts, nonce=nonce, sig=psi_style)
    assert r.status_code == 401 and count_all(db) == (0, 0)


def test_reused_nonce_inside_the_window_is_refused(world):
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    nonce = secrets.token_bytes(16)
    first = post_batch(client, sender, [(recip, BLOB)], sk, nonce=nonce)
    assert first.status_code == 200
    again = post_batch(client, sender, [(recip, BLOB)], sk, nonce=nonce)
    assert again.status_code == 401, "same sender, same nonce, inside the window: a replay"
    assert len(rows(db, "messages")) == 1, "the replay added nothing"


def test_ts_outside_the_120s_window_both_directions(world):
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    now = int(time.time())
    for ts in (now - 121, now + 121):
        r = post_batch(client, sender, [(recip, BLOB)], sk, ts=ts)
        assert r.status_code == 401, ts
    assert count_all(db) == (0, 0)


def test_any_post_signing_mutation_is_refused(world):
    client, db = world
    sender, sk = make_sender(db)
    r1, r2 = fp(), fp()
    register(db, r1, r2)
    allow(db, r1, sender)
    allow(db, r2, sender)
    base = [(r1, BLOB), (r2, BLOB)]
    ts = int(time.time())

    def attempt(pairs):
        # sign the BASE batch, then send the MUTATED items under that signature
        satellite._rate_limiter._hits.clear()  # the per-IP budget is orthogonal to this signature pin
        satellite._identity_send_hits.clear()
        nonce = secrets.token_bytes(16)
        sig = batch_sig(sk, sender, ts, nonce, base)
        items = [{"recipient": r, "encrypted_blob": b} for r, b in pairs]
        return client.post("/send/batch", json={
            "sender_fingerprint": sender, "signature": sig, "ts": ts, "nonce": nonce.hex(), "items": items})

    other = fp()
    register(db, other)
    assert attempt([(other, BLOB), (r2, BLOB)]).status_code == 401, "recipient swapped"
    assert attempt([(r1, BLOB + "AA"), (r2, BLOB)]).status_code == 401, "blob mutated"
    assert attempt([(r2, BLOB), (r1, BLOB)]).status_code == 401, "order matters"
    assert attempt([(r1, BLOB), (r2, BLOB), (r1, BLOB)]).status_code == 401, "item appended"
    assert count_all(db) == (0, 0)


def test_signature_failure_never_reads_recipient_standing(world, monkeypatch):
    """_send_deliverable runs zero times when the signature fails: no standing oracle, however subtle."""
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    calls = []
    real = satellite._send_deliverable
    def spy(*a, **k):
        calls.append(1)
        return real(*a, **k)
    monkeypatch.setattr(satellite, "_send_deliverable", spy)
    bad = post_batch(client, sender, [(recip, BLOB)], sk, sig=base64.b64encode(b"z" * 64).decode())
    assert bad.status_code == 401
    stale = post_batch(client, sender, [(recip, BLOB)], sk, ts=int(time.time()) - 121)
    assert stale.status_code == 401
    assert calls == [], "_send_deliverable must never run on a signature failure"
    # control: a good batch does call it
    good = post_batch(client, sender, [(recip, BLOB)], sk)
    assert good.status_code == 200 and len(calls) == 1


# ── PR #666 review items: S1/S2/C1/F1/B5 ──

def test_s1_known_answer_digest_and_preimage_and_labelled_domain(world):
    """Byte-exact known-answer: digest and preimage computed independently with inline struct/sha256,
    and a signature over the un-labelled five fields is refused."""
    import struct as _struct
    import hashlib as _hashlib
    kat_fp = "ab" * 32
    kat_ts = 1_800_000_000
    kat_nonce = bytes(range(16))
    r1, r2 = "aa" * 32, "bb" * 32
    b1, b2 = "Y2VsbC1vbmU=", "Y2VsbC10d28="
    pairs = [(r1, b1), (r2, b2)]
    # independent digest
    buf = b""
    for recip, blob in pairs:
        rb, bb = recip.encode("utf-8"), blob.encode("utf-8")
        buf += _struct.pack(">H", len(rb)) + rb + _struct.pack(">I", len(bb)) + bb
    expected_digest = _hashlib.sha256(buf).digest()
    literal_digest_hex = "5753d1900b1ebd1585990e6f192db19f74e6fae49fbe1d62d1e41698c7097c88"
    literal_pre_hex = (
        "000000147376726e74792d73656e642d62617463682d7631"
        "00000040" + ("6162" * 32)
        + "00000008000000006b49d200"
        + "00000010000102030405060708090a0b0c0d0e0f"
        + "0000000400000002"
        + "00000020" + literal_digest_hex
    )
    assert expected_digest.hex() == literal_digest_hex
    assert satellite.batch_items_digest(pairs) == bytes.fromhex(literal_digest_hex)
    # independent preimage: six length-prefixed fields, label first
    expected_pre = b""
    for field in (b"svrnty-send-batch-v1", kat_fp.encode("utf-8"), _struct.pack(">q", kat_ts),
                  kat_nonce, _struct.pack(">I", 2), expected_digest):
        expected_pre += _struct.pack(">I", len(field)) + field
    assert expected_pre.hex() == literal_pre_hex
    assert satellite.send_batch_preimage(kat_fp, kat_ts, kat_nonce, 2, expected_digest) == bytes.fromhex(literal_pre_hex)

    # a batch signed over the SAME five fields but WITHOUT the domain label is refused
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    ts = int(time.time())
    nonce = secrets.token_bytes(16)
    live_pairs = [(recip, BLOB)]
    digest = satellite.batch_items_digest(live_pairs)
    bare = b""
    for field in (sender.encode("utf-8"), _struct.pack(">q", ts), nonce, _struct.pack(">I", 1), digest):
        bare += _struct.pack(">I", len(field)) + field  # NO "svrnty-send-batch-v1" label
    sig = base64.b64encode(sk.sign(bare)).decode()
    r = post_batch(client, sender, live_pairs, sk, ts=ts, nonce=nonce, sig=sig)
    assert r.status_code == 401 and count_all(db) == (0, 0)


def test_s2_mutating_last_or_middle_item_after_signing_is_refused(world):
    client, db = world
    sender, sk = make_sender(db)
    r1, r2, r3 = fp(), fp(), fp()
    register(db, r1, r2, r3)
    for x in (r1, r2, r3):
        allow(db, x, sender)
    base = [(r1, BLOB), (r2, BLOB), (r3, BLOB)]
    ts = int(time.time())

    def attempt(pairs):
        satellite._rate_limiter._hits.clear()
        satellite._identity_send_hits.clear()
        nonce = secrets.token_bytes(16)
        sig = batch_sig(sk, sender, ts, nonce, base)  # signed over the UN-mutated base
        items = [{"recipient": r, "encrypted_blob": b} for r, b in pairs]
        return client.post("/send/batch", json={
            "sender_fingerprint": sender, "signature": sig, "ts": ts, "nonce": nonce.hex(), "items": items})

    mutated_last = [(r1, BLOB), (r2, BLOB), (r3, BLOB + "AA")]
    assert attempt(mutated_last).status_code == 401, "last item mutated"
    mutated_middle = [(r1, BLOB), (r2, BLOB + "AA"), (r3, BLOB)]
    assert attempt(mutated_middle).status_code == 401, "middle item mutated"
    assert count_all(db) == (0, 0)


def test_c1_packed_signature_without_separate_fields_is_refused(world):
    """The packed 'ts:nonce:sig' alias is gone: one wire shape only."""
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    ts = int(time.time())
    nonce = secrets.token_bytes(16)
    sig = batch_sig(sk, sender, ts, nonce, [(recip, BLOB)])
    packed = f"{ts}:{nonce.hex()}:{sig}"
    r = client.post("/send/batch", json={
        "sender_fingerprint": sender, "signature": packed,
        "items": [{"recipient": recip, "encrypted_blob": BLOB}],
    })
    assert r.status_code == 401 and count_all(db) == (0, 0)


def test_f1_concurrent_same_nonce_integrity_error_is_401_not_500(world, monkeypatch):
    """A nonce that appears between the replay check and the insert (a concurrent winner) is a 401."""
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    real_verify = satellite.verify_batch_signature

    def racing_verify(db_conn, fprint, ts, nonce_bytes, pairs, sig):
        ok = real_verify(db_conn, fprint, ts, nonce_bytes, pairs, sig)
        if ok:
            # simulate the concurrent winner: the nonce now exists by the time the endpoint's own insert runs,
            # so its INSERT hits the PRIMARY KEY exactly as a lost race would
            db_conn.execute("INSERT INTO batch_nonces (sender_fingerprint, nonce, ts) VALUES (?, ?, ?)",
                            (fprint, nonce_bytes.hex(), ts))
        return ok

    monkeypatch.setattr(satellite, "verify_batch_signature", racing_verify)
    r = post_batch(client, sender, [(recip, BLOB)], sk)
    assert r.status_code == 401, f"must be 401, never 500 — got {r.status_code}"
    assert count_all(db) == (0, 0), "nothing lands when the nonce race is lost"


def test_b5_hourly_budget_bounds_batches_and_leaves_other_senders_alone(world, monkeypatch):
    client, db = world
    sender_a, sk_a = make_sender(db)
    sender_b, sk_b = make_sender(db)
    unknown = fp()  # unknown recipient: everything sinks, and the sink still counts toward the budget
    monkeypatch.setattr(satellite, "SENDER_HOURLY_BYTES_BUDGET", 3 * BLOB_LEN)

    satellite._identity_send_hits.clear()
    first = post_batch(client, sender_a, [(unknown, BLOB), (unknown, BLOB)], sk_a)
    assert first.status_code == 200, "two blobs fit inside 3x the blob size"
    assert len(rows(db, "send_sink")) == 2

    satellite._rate_limiter._hits.clear()
    satellite._identity_send_hits.clear()
    over = post_batch(client, sender_a, [(unknown, BLOB), (unknown, BLOB)], sk_a)
    assert over.status_code == 429, "the crossing batch is refused wholesale"
    assert len(rows(db, "send_sink")) == 2, "NONE of the refused batch's items land anywhere"
    assert rows(db, "messages") == []

    satellite._rate_limiter._hits.clear()
    satellite._identity_send_hits.clear()
    other = post_batch(client, sender_b, [(unknown, BLOB)], sk_b)
    assert other.status_code == 200 and other.json() == {"status": "queued"}, "sender B's budget is untouched"


def test_b5_plain_send_also_enforces_the_hourly_budget(world, monkeypatch):
    client, db = world
    monkeypatch.setattr(satellite, "verify_request_signature", lambda *a, **k: True)
    monkeypatch.setattr(satellite, "SENDER_HOURLY_BYTES_BUDGET", 2 * BLOB_LEN)
    sender = fp()
    register(db, sender)
    unknown = fp()
    def plain_send():
        satellite._identity_send_hits.clear()
        return client.post("/send", json={
            "recipient": unknown, "sender_fingerprint": sender, "encrypted_blob": BLOB, "signature": "1:x"})
    assert plain_send().status_code == 200
    assert plain_send().status_code == 200, "two blobs exactly hit the 2x budget"
    third = plain_send()
    assert third.status_code == 429 and third.json()["detail"] == "Per-sender hourly byte budget exceeded"
    assert len(rows(db, "send_sink")) == 2, "the refused send lands nothing"


def test_b5_delivered_messages_count_toward_the_hourly_budget(world, monkeypatch):
    client, db = world
    sender, sk = make_sender(db)
    recip = fp()
    register(db, recip)
    allow(db, recip, sender)
    monkeypatch.setattr(satellite, "verify_request_signature", lambda *a, **k: True)
    monkeypatch.setattr(satellite, "SENDER_HOURLY_BYTES_BUDGET", 2 * BLOB_LEN)

    # Two already-delivered rows exactly fill the sender's hourly budget. They are in messages,
    # not send_sink; a budget that ignores delivered rows must fail this pin.
    now = satellite.now_iso()
    for _ in range(2):
        db.execute("INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at, retrieved, retrieved_at) VALUES (?, ?, ?, ?, 1, ?)",
                   (recip, sender, BLOB, now, now))
    db.commit()
    assert count_all(db) == (2, 0)

    satellite._rate_limiter._hits.clear()
    satellite._identity_send_hits.clear()
    plain = client.post("/send", json={
        "recipient": recip, "sender_fingerprint": sender, "encrypted_blob": BLOB, "signature": "1:x"})
    assert plain.status_code == 429 and plain.json()["detail"] == "Per-sender hourly byte budget exceeded"
    assert count_all(db) == (2, 0), "the refused plain /send lands nothing"

    satellite._rate_limiter._hits.clear()
    satellite._identity_send_hits.clear()
    batch = post_batch(client, sender, [(recip, BLOB)], sk)
    assert batch.status_code == 429 and batch.json()["detail"] == "Per-sender hourly byte budget exceeded"
    assert count_all(db) == (2, 0), "the refused batch lands nothing"


def test_b5_global_send_sink_cap_purges_oldest_first_without_error(world, monkeypatch):
    client, db = world
    monkeypatch.setattr(satellite, "verify_request_signature", lambda *a, **k: True)
    monkeypatch.setattr(satellite, "GLOBAL_SEND_SINK_BYTES_CAP", 2 * BLOB_LEN)
    monkeypatch.setattr(satellite, "SENDER_HOURLY_BYTES_BUDGET", 100 * BLOB_LEN)  # isolate the global cap dimension
    sender = fp()
    register(db, sender)
    unknown = fp()
    blobs = [BLOB[:-2] + f"{i:02d}" for i in range(5)]
    assert all(len(b.encode()) == BLOB_LEN for b in blobs)
    for blob in blobs:
        satellite._identity_send_hits.clear()
        r = client.post("/send", json={
            "recipient": unknown, "sender_fingerprint": sender, "encrypted_blob": blob, "signature": "1:x"})
        assert r.status_code == 200 and r.json() == {"status": "queued"}, "purging is never an error and never a different reply"
    total = db.execute("SELECT COALESCE(SUM(LENGTH(CAST(encrypted_blob AS BLOB))), 0) FROM send_sink").fetchone()[0]
    assert total <= 2 * BLOB_LEN, f"sink bytes {total} stay within the global cap"
    remaining_blobs = [row[0] for row in db.execute("SELECT encrypted_blob FROM send_sink ORDER BY id ASC").fetchall()]
    assert remaining_blobs == blobs[-2:], "oldest rows purged first, newest two retained"
    assert total == 2 * BLOB_LEN
