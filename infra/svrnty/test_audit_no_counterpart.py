"""The satellite's audit_log never names the OTHER person, and never carries an id that joins to a row that does.

audit_log rows are kept for 30 days (and in every backup taken meanwhile). A Block, a removal, a message, a handshake or a PSI run must
not leave a line saying who it was with. The owner's own fingerprint column stays (the owner reads their own trail); the event
name and the time stay; pure counts stay.

Run (from infra/svrnty, with the packages pinned in the Dockerfile plus pytest and httpx installed):
    python -m pytest test_audit_no_counterpart.py -q

T1 drives every endpoint that writes such a line through the real handlers. Signature checks and the PSI envelope are stubbed, because
what is under test is what each handler WRITES, not who may call it (other tests cover auth). Each counterpart is a random 64-hex
fingerprint, and every column of every audit_log row is scanned for ANY 8-hex piece of it, not only the 16-hex prefix the code used to write.
T1b records every id the flows mint (handshake, PSI session, group, message) and scans for those too: the allow-list is empty.
T2 reads satellite.py itself, so a NEW call site can't put an id back: every audit(...) call and every raw "INSERT INTO audit_log".
"""
import ast
import json
import os
import re
import secrets
import sqlite3
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ["SATELLITE_DATA"] = tempfile.mkdtemp(prefix="satellite-audit-test-")
os.environ.setdefault("SATELLITE_MODE", "full")
import satellite  # noqa: E402

HERE = Path(__file__).resolve().parent
BLOB = __import__("base64").b64encode(secrets.token_bytes(160)).decode()   # random bytes: what reject_plaintext accepts as ciphertext


def fp() -> str:
    return secrets.token_hex(32)


def pieces(hex64: str, n: int = 8):
    """Every n-hex window of a fingerprint: a counterpart is named if ANY of these appears."""
    return {hex64[i:i + n] for i in range(0, len(hex64) - n + 1)}


@pytest.fixture()
def world(monkeypatch):
    monkeypatch.setattr(satellite, "verify_request_signature", lambda *a, **k: True)
    monkeypatch.setattr(satellite, "verify_allowed_change_signature", lambda *a, **k: True)
    monkeypatch.setattr(satellite, "_open_psi_sealed", lambda body: body)
    monkeypatch.setattr(satellite, "_valid_response_pub", lambda v: True)
    monkeypatch.setattr(satellite, "_seal_psi_to", lambda result, key: {"sealed": True})
    monkeypatch.setattr(satellite._rate_limiter, "check", lambda ip, path: (True, 999))
    satellite.init_db()
    client = TestClient(satellite.app)
    db = sqlite3.connect(str(satellite.DB_PATH))
    db.execute("DELETE FROM audit_log")
    db.commit()
    return client, db


def register(db, *fps):
    for f in fps:
        db.execute("INSERT OR IGNORE INTO identities (fingerprint, public_key, registered_at) VALUES (?, ?, ?)",
                   (f, secrets.token_hex(32), satellite.now_iso()))
    db.commit()


def allow(db, owner, sender):
    db.execute("INSERT OR IGNORE INTO allowed_senders (owner_fingerprint, sender_fingerprint, added_at) VALUES (?, ?, ?)",
               (owner, sender, satellite.now_iso()))
    db.commit()


def audit_rows(db):
    return db.execute("SELECT * FROM audit_log ORDER BY id").fetchall()


def leaks(db, secret_pieces, own_fp=None):
    """Rows (as text) in which any piece appears, in ANY column. A row whose fingerprint column IS the counterpart is that
    person's own trail (their own action, e.g. answering a handshake): it is theirs, not a line naming them, so it is skipped."""
    out = []
    for row in audit_rows(db):
        if own_fp is not None and row[2] == own_fp:
            continue
        text = " ".join("" if v is None else str(v) for v in row).lower()
        hit = sorted(p for p in secret_pieces if p.lower() in text)
        if hit:
            out.append((row, hit[:3]))
    return out


def events(db):
    return [r[0] for r in db.execute("SELECT event FROM audit_log ORDER BY id")]


# ---------------------------------------------------------------------------------------------------------------------
# T1 + T1b: each flow, driven through the app
# ---------------------------------------------------------------------------------------------------------------------

def run_flows(client, db):
    """Drive every audited flow once. Returns (owner, counterparts, minted ids) and asserts each flow wrote its event."""
    owner, x_allow, x_send, x_hs, x_block, x_card, x_group, x_psi, x_psi2 = (fp() for _ in range(9))
    register(db, owner, x_allow, x_send, x_hs, x_block, x_card, x_group, x_psi, x_psi2)
    minted = set()

    # allowed_added + mutual_contact (x_allow already lists owner -> mutual), then allowed_removed
    allow(db, x_allow, owner)
    r = client.post(f"/allowed/{owner}", json={"sender_fingerprint": x_allow, "signature": "1:sig"})
    assert r.status_code == 200, r.text
    r = client.delete(f"/allowed/{owner}/{x_allow}", headers={"X-Signature": "1:sig"})
    assert r.status_code == 200, r.text

    # message_queued (owner receives from x_send) and plaintext_rejected
    allow(db, owner, x_send)
    r = client.post("/send", json={"recipient": owner, "sender_fingerprint": x_send, "encrypted_blob": BLOB, "signature": "1:sig"})
    assert r.status_code == 200, r.text
    mid = (r.json() or {}).get("message_id") or (r.json() or {}).get("id")
    if mid:
        minted.add(str(mid))
    minted |= {str(m[0]) for m in db.execute("SELECT id FROM messages")}
    r = client.post("/send", json={"recipient": owner, "sender_fingerprint": x_send,
                                  "encrypted_blob": "hello this is plain readable text", "signature": "1:sig"})
    assert r.status_code in (400, 422), r.text

    # handshake_initiated (owner -> x_hs), then handshake_<step> by x_hs
    r = client.post("/handshake/initiate", json={"initiator_fingerprint": owner, "target_fingerprint": x_hs,
                                                "hello_message": "", "signature": "1:sig"})
    assert r.status_code == 200, r.text
    hid = r.json().get("handshake_id")
    assert hid is not None, r.json()
    minted.add(str(hid))
    r = client.post("/handshake/respond", json={"handshake_id": hid, "responder_fingerprint": x_hs,
                                               "response_message": "", "signature": "1:sig"})
    assert r.status_code == 200, r.text

    # block + unblock
    for path in ("/trust/block", "/trust/unblock"):
        r = client.post(path, json={"blocker_fingerprint": owner, "blocked_fingerprint": x_block, "signature": "1:sig"})
        assert r.status_code == 200, (path, r.text)

    # contact_card_stored + contact_card_revoked
    r = client.post("/contact-card/store", json={"owner_fingerprint": owner, "recipient_fingerprint": x_card,
                                                "encrypted_card": BLOB, "signature": "1:sig"})
    assert r.status_code == 200, r.text
    r = client.delete(f"/contact-card/{owner}/{x_card}", params={"signature": "1:sig"})
    assert r.status_code == 200, r.text

    # group_created, group_message, group_plaintext_rejected
    r = client.post("/group/create", json={"creator_fingerprint": owner, "name": "g", "member_fingerprints": [x_group],
                                          "signature": "1:sig", "encrypted_keys": {owner: {}, x_group: {}}})
    assert r.status_code == 200, r.text
    gid = r.json().get("group_id")
    assert gid, r.json()
    minted.add(str(gid))
    r = client.post(f"/group/{gid}/send", json={"sender_fingerprint": owner, "encrypted_blob": BLOB, "signature": "1:sig"})
    assert r.status_code == 200, r.text
    r = client.post(f"/group/{gid}/send", json={"sender_fingerprint": owner,
                                               "encrypted_blob": "hello this is plain readable text", "signature": "1:sig"})
    assert r.status_code in (400, 422), r.text

    # psi_initiated (owner <-> x_psi mutual), psi_responded, psi_completed; a second session for psi_cancelled
    for x in (x_psi, x_psi2):   # PSI needs both directions; one session per pair per day, so the cancel runs with x_psi2
        allow(db, owner, x)
        allow(db, x, owner)
    blinded = [secrets.token_hex(32) for _ in range(3)]

    def psi_start(x):
        r = client.post("/trust/psi/initiate", json={"initiator_fingerprint": owner, "responder_fingerprint": x,
                                                    "blinded_set": blinded, "signature": "1:sig", "response_pub": {}})
        assert r.status_code == 200, r.text
        sid = r.json().get("session_id")
        assert sid, r.json()
        minted.add(str(sid))
        return sid

    sid = psi_start(x_psi)
    r = client.post(f"/trust/psi/session/{sid}/respond", json={
        "responder_fingerprint": x_psi, "responder_blinded_set": blinded, "reblinded_initiator_set": blinded, "signature": "1:sig"})
    assert r.status_code == 200, r.text
    r = client.get(f"/trust/psi/session/{sid}/result", params={"fingerprint": owner}, headers={"X-Signature": "1:sig"})
    assert r.status_code == 200, r.text
    sid2 = psi_start(x_psi2)
    r = client.delete(f"/trust/psi/session/{sid2}", params={"fingerprint": owner}, headers={"X-Signature": "1:sig"})
    assert r.status_code == 200, r.text

    counterparts = {"allow": x_allow, "send": x_send, "handshake": x_hs, "block": x_block, "card": x_card,
                    "group": x_group, "psi": x_psi, "psi2": x_psi2}
    return owner, counterparts, minted


EVENTS = {"allowed_added", "mutual_contact", "allowed_removed", "message_queued", "plaintext_rejected", "handshake_initiated",
          "block", "unblock", "contact_card_stored", "contact_card_revoked", "group_created", "group_message",
          "group_plaintext_rejected", "psi_initiated", "psi_responded", "psi_completed", "psi_cancelled"}


def test_every_flow_writes_its_event(world):
    client, db = world
    run_flows(client, db)
    seen = set(events(db))
    missing = EVENTS - seen
    assert not missing, f"flows did not reach these audit events: {sorted(missing)} (seen {sorted(seen)})"
    assert any(e.startswith("handshake_") and e != "handshake_initiated" for e in seen), sorted(seen)


def test_T1_no_counterpart_in_any_audit_row(world):
    client, db = world
    owner, counterparts, _ = run_flows(client, db)
    # F1: symmetric. EVERY party, owner included, must not be named in any row that isn't their own: a line in the
    # other person's trail naming the owner is the same defect seen from the other side.
    parties = dict(counterparts, owner=owner)
    found = {name: leaks(db, pieces(x), own_fp=x) for name, x in parties.items()}
    found = {k: v for k, v in found.items() if v}
    assert not found, "audit_log names the other person: " + "; ".join(
        f"{k}: {[(r[1], r[3]) for r, _ in v]}" for k, v in found.items())


def test_T1b_no_minted_id_in_any_audit_row(world):
    client, db = world
    _, _, minted = run_flows(client, db)
    assert minted, "the flows minted no ids: T1b would be vacuous"
    hits = []
    for row in audit_rows(db):
        details = "" if row[3] is None else str(row[3])
        # pure counts are allowed and may equal a small minted id by chance: take them out before looking for ids
        details = re.sub(r"\b(members|seq|count|set_size|messages|allowed|version)=\d+", "", details)
        for mid in minted:
            if re.search(r"(?<![0-9A-Za-z])" + re.escape(mid) + r"(?![0-9A-Za-z])", details):
                hits.append((row[1], details, mid))
    assert not hits, f"audit_log carries ids that join to rows naming the other party: {hits}"


def test_T3_owner_still_reads_the_events(world):
    client, db = world
    owner, _, _ = run_flows(client, db)
    r = client.get(f"/audit/{owner}", params={"limit": 200}, headers={"X-Signature": "1:sig"})
    assert r.status_code == 200, r.text
    got = {e["event"] for e in r.json()["entries"]}
    for e in ("allowed_added", "allowed_removed", "block", "unblock", "handshake_initiated", "contact_card_stored",
              "contact_card_revoked", "group_created", "psi_initiated", "psi_completed", "psi_cancelled", "message_queued"):
        assert e in got, (e, sorted(got))
    rows = db.execute("SELECT event, details, timestamp FROM audit_log WHERE fingerprint = ? ORDER BY id", (owner,)).fetchall()
    as_dicts = [{"event": a, "details": b, "timestamp": c} for a, b, c in rows]
    assert satellite._audit_chain_hash(as_dicts) == satellite._audit_chain_hash(as_dicts)


# ---------------------------------------------------------------------------------------------------------------------
# T2: the source guard
# ---------------------------------------------------------------------------------------------------------------------

# F3: an ALLOW-list of what may be interpolated into audit details, per event. Anything else fails closed,
# so a new call site with an innocent-looking variable name can't slip an id past the guard. len(...) is always a count.
# Every entry is the owner's OWN data, a count, or already public. Adding an entry is a review decision, not a test fix.
ALLOWED_INTERP = {
    ("register", "req.display_name"), ("register", "req.identity_type"),    # the owner's own registration
    ("key_revocation", "req.reason"),
    ("key_revocation", "req.successor"),       # already public: revocations table + GET /revocation/{fp}
    ("mailbox_register", "stored_epoch"),
    ("mailbox_register", "req.mailbox_fp[:16]"),   # the owner's OWN mailbox<->identity link: a separate change, tracked
    ("identity_deleted", "allowed_count"), ("identity_deleted", "msg_count"), ("identity_deleted", "now"),
    ("group_message", "next_seq"),
    ("ttl_cleanup", "count"), ("cleanup", "deleted"), ("cleanup", "psi_deleted"),
    ("cleanup", "a['audit']"), ("cleanup", "a['audit_naming']"), ("cleanup", "a['handshakes']"),   # row counts from _purge_audit
    ("candle_stored", "version"),   # raw insert: a candle version number (len(matched) in the migration is a count)
}
RAW_INSERT_ALLOWED = {"migration_trust_to_allowed", "candle_stored"}   # their details are counts / a version number
# The retention cleanup's two DELETEs, by exact text (whitespace-normalised, lower case). A DELETE adds no name, but any
# OTHER statement naming audit_log still fails closed: a changed WHERE clause is a new statement and needs review here.
AUDIT_DELETES_ALLOWED = {
    "delete from audit_log where datetime(timestamp) < datetime(?)",
    "delete from audit_log where event = ? and substr(details, 1, ?) = ?",
}


RAW_WRITE = re.compile(r"\b(insert(\s+or\s+\w+)?\s+into|replace\s+into|update)\s+audit_log\b", re.I)


def details_findings(det, ev):
    """Why a details expression could carry an id (empty = fine). A literal string or None is fine; an f-string may
    interpolate only counts (len(...)) and the (event, expression) pairs in ALLOWED_INTERP; anything else fails closed."""
    if det is None or (isinstance(det, ast.Constant) and (det.value is None or isinstance(det.value, str))):
        return []
    if not isinstance(det, ast.JoinedStr):
        return ["details is not a literal or f-string (fail closed)"]
    why = []
    for v in det.values:
        if isinstance(v, ast.FormattedValue):
            expr = ast.unparse(v.value)
            is_count = re.fullmatch(r"len\([^()]*\)", expr) is not None   # a count is not an id
            if not is_count and (ev, expr) not in ALLOWED_INTERP:
                why.append(f"details interpolates {expr}, which is not on the allow-list for {ev}")
    return why


def audit_findings(source: str):
    """Every audit(...) whose details could carry an id, and every raw write to audit_log outside audit() (its details scanned
    the same way). BOUND: audit called as an attribute or through an alias (x.audit(...), a = audit) is not seen, and an id
    put in a local first and then allow-listed by mistake passes it: T1/T1b catch those (mutants A/B and e4)."""
    tree = ast.parse(source)
    out = []
    audit_def = None
    for n in ast.walk(tree):
        if isinstance(n, ast.FunctionDef) and n.name == "audit":
            audit_def = n
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "audit":
            ev = n.args[1].value if len(n.args) > 1 and isinstance(n.args[1], ast.Constant) else "<computed>"
            if any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords):
                out.append((n.lineno, ev, "details passed through * or ** expansion (fail closed)"))
                continue
            det = n.args[3] if len(n.args) > 3 else next((k.value for k in n.keywords if k.arg == "details"), None)
            out += [(n.lineno, ev, why) for why in details_findings(det, ev)]
    located = set()   # SQL constants that sit as args[0] of a write call (handled below, details located)
    in_audit = lambda node: audit_def is not None and audit_def.lineno <= node.lineno <= (audit_def.end_lineno or audit_def.lineno)
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str)):
            continue
        if RAW_WRITE.search(n.args[0].value):
            located.add(id(n.args[0]))
        sql = n.args[0].value
        if not RAW_WRITE.search(sql):
            continue
        if audit_def is not None and audit_def.lineno <= n.lineno <= (audit_def.end_lineno or audit_def.lineno):
            continue
        out.append((n.lineno, "<raw insert>", "raw write to audit_log outside audit()"))
        # R1: the details a raw write puts in the log get the same scan as audit()'s details
        cols = re.search(r"\(([^)]*)\)\s*values", sql, re.I)
        names = [c.strip().lower() for c in cols.group(1).split(",")] if cols else []
        values = n.args[1] if len(n.args) > 1 else None
        if "details" not in names or not isinstance(values, ast.Tuple) or len(values.elts) != len(names):
            out.append((n.lineno, "<raw details>", "raw audit_log write whose details can't be located (fail closed)"))
            continue
        ev_node = values.elts[names.index("event")] if "event" in names else None
        raw_ev = ev_node.value if isinstance(ev_node, ast.Constant) else "<raw>"   # the allow-list is per event here too
        out += [(n.lineno, "<raw details>", why) for why in details_findings(values.elts[names.index("details")], raw_ev)]
    # R3: SQL held in a variable or built as an f-string is not args[0] of a write call, so its details can't be
    # located: any other string piece that writes audit_log fails closed.
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and RAW_WRITE.search(n.value) \
                and id(n) not in located and not in_audit(n):
            out.append((n.lineno, "<raw sql>", "audit_log SQL outside a locatable write (fail closed)"))
    # e16/e17: a quoted or schema-qualified name ("audit_log", main.audit_log) escapes RAW_WRITE. So ANY other string
    # that names audit_log fails closed, unless it is a docstring, a read-only SELECT, or the schema's own CREATE lines.
    docstrings = {id(b.body[0].value) for b in ast.walk(tree)
                  if isinstance(b, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and b.body
                  and isinstance(b.body[0], ast.Expr) and isinstance(b.body[0].value, ast.Constant)}
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Constant) and isinstance(n.value, str) and re.search("audit_log", n.value, re.I)):
            continue
        if id(n) in docstrings or id(n) in located or in_audit(n):
            continue
        norm = " ".join(n.value.split()).lower()
        if norm.startswith("select ") and not re.search(r"\b(insert|update|replace|delete|drop|alter)\b", norm):
            continue
        if norm in AUDIT_DELETES_ALLOWED:
            continue
        rest = norm.replace("create table if not exists audit_log (", "").replace("on audit_log(", "")
        if "audit_log" not in rest:
            continue
        if RAW_WRITE.search(n.value):
            continue   # already reported above as "<raw sql>"
        out.append((n.lineno, "<audit_log sql>", "a string names audit_log outside the known statements (fail closed)"))
    return out


def test_T2_source_guard():
    src = (HERE / "satellite.py").read_text()
    findings = [f for f in audit_findings(src) if f[1] != "<raw insert>"]
    assert not findings, f"audit() calls that can carry an id: {findings}"


def test_T2_raw_inserts_are_only_the_two_known_ones():
    src = (HERE / "satellite.py").read_text()
    raws = [f for f in audit_findings(src) if f[1] == "<raw insert>"]
    assert len(raws) == len(RAW_INSERT_ALLOWED), f"raw INSERT INTO audit_log outside audit(): {raws}"
    lines = src.splitlines()
    for lineno, _, _ in raws:
        window = "\n".join(lines[lineno - 1: lineno + 3])
        assert any(e in window for e in RAW_INSERT_ALLOWED), f"unknown raw audit insert at :{lineno}: {window}"


def test_T2_guard_fires_on_synthetic_bad_code_CONTROL():
    bad = '''
def audit(db, event, fingerprint=None, details=None):
    db.execute("INSERT INTO audit_log (event, fingerprint, details, timestamp) VALUES (?, ?, ?, ?)", (event, fingerprint, details, 1))

def h(db, req, o, d, x):
    audit(db, "x", o, f"to={req.target_fingerprint}")
    audit(db, "y", o, d)
    audit(db, "z", o, f"session={session_id}")
    audit(db, "ok", o, f"count={len(ids)}")
    audit(db, "v", o, f"peer={peer}")
    db.execute("INSERT INTO audit_log (event, fingerprint, details, timestamp) VALUES (?, ?, ?, ?)", ("w", o, f"to={x.target_fingerprint}", 1))
    db.execute("INSERT OR IGNORE INTO audit_log (event, details, timestamp) VALUES (?, ?, ?)", ("a", "n", 1))
    db.execute("REPLACE INTO audit_log (event, details, timestamp) VALUES (?, ?, ?)", ("b", "n", 1))
    db.execute("INSERT  INTO   audit_log (event, details, timestamp) VALUES (?, ?, ?)", ("c", "n", 1))
    db.execute("UPDATE audit_log SET details = ? WHERE id = ?", (x, 1))
    q = "UPDATE audit_log SET details = ? WHERE id = ?"
    db.execute(q, (x, 1))
    db.execute(f"INSERT INTO audit_log (event, details, timestamp) VALUES ('{x}', ?, ?)", (1, 2))
    db.execute('INSERT INTO "audit_log" (event, details, timestamp) VALUES (?, ?, ?)', ("q", x, 1))
    db.execute("INSERT INTO main.audit_log (event, details, timestamp) VALUES (?, ?, ?)", ("m", x, 1))
    audit(db, "s", o, **{"details": f"ids={x}"})
    audit(db, "t", *rest)
'''
    found = audit_findings(bad)
    by_line = {}
    for lineno, ev, why in found:
        by_line.setdefault(lineno, []).append((ev, why))
    kinds = sorted((f[1], f[2].split(" ")[0]) for f in found)
    assert all((e, "details") in kinds for e in ("x", "y", "z", "v")), found   # v: an innocent name, not allow-listed (F3)
    assert not any(f[1] == "ok" for f in found), found
    raw_lines = sorted(l for l, evs in by_line.items() if any(e == "<raw insert>" for e, _ in evs))
    assert len(raw_lines) == 5, f"every raw write form must be flagged (insert, insert or ignore, replace, spaced, update): {found}"
    assert any(f[1] == "<raw details>" and "target_fingerprint" in f[2] for f in found), f"R1: an id in a raw write's details: {found}"
    assert sum(1 for f in found if f[1] == "<raw sql>") == 2, f"R3: SQL in a variable and in an f-string: {found}"
    assert sum(1 for f in found if f[1] == "<audit_log sql>") == 2, f"e16/e17: quoted + schema-qualified names: {found}"
    assert {f[1] for f in found if "expansion" in f[2]} == {"s", "t"}, f"e19: ** and * into audit(): {found}"
    assert any(f[1] == "<raw details>" and "be located" in f[2] for f in found), f"UPDATE's details can't be located: {found}"
