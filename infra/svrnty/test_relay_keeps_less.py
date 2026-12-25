"""The satellite keeps no more about who met whom than it says.
Run from infra/svrnty:  python3 -m pytest -q test_relay_keeps_less.py

K1  the rate limiter never holds a path: only the address and the limited prefix.
K2  a limit is per address, whatever ids the address asks for; other prefixes and other addresses count apart.
K3  a discovery session that was answered and never fetched is purged, its hour counted from the answer.
K4  without SVRNTY_TRUST_ROUTES=1 the discovery routes refuse; deleting a session and the public key do not.
K5  without it, only an identity registered as an agent can add to its list of who may /send to it; everybody can take a row off."""
import os
import tempfile
from datetime import datetime, timedelta, timezone

os.environ["SATELLITE_DATA"] = tempfile.mkdtemp(prefix="satellite-keeps-less-test-")
os.environ["SATELLITE_MODE"] = "full"
os.environ.pop("SVRNTY_TRUST_ROUTES", None)

import pytest  # noqa: E402
import satellite  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

assert str(satellite.DB_PATH).startswith(os.environ["SATELLITE_DATA"]), "refusing: DB not isolated"
satellite.init_db()
satellite.init_psi_tables()

A, B = "a" * 64, "b" * 64
NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
client = TestClient(satellite.app, raise_server_exceptions=False)
OFF = satellite.TRUST_ROUTES_OFF


@pytest.fixture(autouse=True)
def _clean():
    satellite._rate_limiter._hits.clear()


def test_k1_no_path_in_the_limiter():
    lim = satellite.RateLimiter()
    for i in range(5):
        lim.check("203.0.113.7", f"/route/{i:064x}")
    lim.check("203.0.113.7", f"/mailbox/{A}")
    assert set(lim._hits["203.0.113.7"]) == {"/route", "/mailbox"}
    assert set(satellite.RATE_LIMITS) >= set(lim._hits["203.0.113.7"])


def test_k2_limit_is_per_address():
    lim = satellite.RateLimiter()
    n = satellite.RATE_LIMITS["/mailbox"]
    assert [lim.check("203.0.113.7", f"/mailbox/{i:064x}")[0] for i in range(n + 1)] == [True] * n + [False]
    assert lim.check("203.0.113.7", "/route/x")[0], "another prefix counts apart"
    assert lim.check("203.0.113.8", "/mailbox/x")[0], "another address counts apart"
    assert lim.check("203.0.113.7", "/health") == (True, -1), "a road without a limit is not counted"
    assert "/health" not in lim._hits["203.0.113.7"]


def test_k3_answered_sessions_are_purged():
    db = satellite.get_db()
    db.execute("DELETE FROM psi_sessions")
    for f in (A, B):
        db.execute("INSERT OR IGNORE INTO identities (fingerprint, public_key, display_name, registered_at) VALUES (?, 'k', 'n', ?)", (f, NOW.isoformat()))
    ago = lambda m: (NOW - timedelta(minutes=m)).isoformat()  # noqa: E731
    rows = [("old", A, B, "responded", ago(200), ago(61)), ("late-answer", B, A, "responded", ago(119), ago(59)),
            ("no-answer-time", A, A, "responded", ago(61), None)]
    for r in rows:
        db.execute("INSERT INTO psi_sessions (session_id, initiator, responder, initiator_blinded, status, created_at, completed_at)"
                   " VALUES (?, ?, ?, '[]', ?, ?, ?)", r)
    _, gone = satellite._purge_retained(db, NOW)
    assert gone == 2
    assert [r[0] for r in db.execute("SELECT session_id FROM psi_sessions")] == ["late-answer"]
    db.close()


ROADS = [("POST", "/trust/psi/initiate"), ("GET", f"/trust/psi/pending/{A}"), ("POST", "/trust/psi/session/s1/blinded"),
         ("POST", "/trust/psi/session/s1/respond"), ("GET", f"/trust/psi/session/s1/result?fingerprint={A}")]


INBOUND = ("GET", f"/allowed/{A}/inbound")  # who added me: the app's proxy refuses it by the same setting


@pytest.mark.parametrize("method,path", ROADS + [INBOUND])
def test_k4_discovery_is_off_unless_turned_on(method, path, monkeypatch):
    for value in (None, "", "0", "true"):
        monkeypatch.delenv("SVRNTY_TRUST_ROUTES", raising=False)
        if value is not None:
            monkeypatch.setenv("SVRNTY_TRUST_ROUTES", value)
        r = client.request(method, path, json={} if method == "POST" else None)
        assert (r.status_code, r.json().get("detail")) == (403, OFF), (value, r.text)
        satellite._rate_limiter._hits.clear()
    monkeypatch.setenv("SVRNTY_TRUST_ROUTES", "1")
    r = client.request(method, path, json={} if method == "POST" else None)
    assert OFF not in r.text


def test_k4_every_discovery_road_is_listed():
    have = {(m, r.path) for r in satellite.app.routes if r.path.startswith("/trust/psi/") for m in r.methods - {"HEAD"}}
    open_roads = {("GET", "/trust/psi/satellite-key"), ("DELETE", "/trust/psi/session/{session_id}")}
    guarded = {(m, p.split("?")[0].replace("s1", "{session_id}").replace(A, "{fingerprint}")) for m, p in ROADS}
    assert have == open_roads | guarded, "a new discovery road needs the guard and a line in ROADS"


def test_k4_what_is_never_refused():
    r = client.request("DELETE", f"/trust/psi/session/s1?fingerprint={A}", headers={"X-Signature": "1:sig"})
    assert OFF not in r.text, "taking a session away"


@pytest.mark.parametrize("kind,setting,status", [("agent", None, 200), ("human", None, 403), ("hybrid", None, 403), (None, None, 403),
                                                 ("human", "1", 200), ("agent", "1", 200)])
def test_k5_only_an_agent_keeps_a_list_while_discovery_is_off(kind, setting, status, monkeypatch):
    monkeypatch.setattr(satellite, "verify_allowed_change_signature", lambda *a, **k: True)
    monkeypatch.setattr(satellite, "_allowed_signed_unix", lambda s: 2_000_000_000)
    monkeypatch.delenv("SVRNTY_TRUST_ROUTES", raising=False)
    if setting:
        monkeypatch.setenv("SVRNTY_TRUST_ROUTES", setting)
    db = satellite.get_db()
    db.execute("DELETE FROM allowed_senders")
    db.execute("DELETE FROM identities")
    for f, t in ((A, kind), (B, "human")):
        if t:
            db.execute("INSERT INTO identities (fingerprint, public_key, display_name, registered_at, identity_type) VALUES (?, 'k', 'n', ?, ?)", (f, NOW.isoformat(), t))
    db.commit()
    r = client.post(f"/allowed/{A}", json={"sender_fingerprint": B, "signature": "2000000000:c2ln"})
    assert r.status_code == status, r.text
    assert db.execute("SELECT COUNT(*) FROM allowed_senders").fetchone()[0] == (1 if status == 200 else 0)
    # Taking a person off works for everybody, whatever the setting.
    db.execute("INSERT OR IGNORE INTO allowed_senders (owner_fingerprint, sender_fingerprint, added_at) VALUES (?, ?, 'x')", (A, B)) if kind else None
    db.commit()
    r = client.delete(f"/allowed/{A}/{B}", headers={"X-Signature": "2000000001:c2ln"})
    assert OFF not in r.text
    assert db.execute("SELECT COUNT(*) FROM allowed_senders").fetchone()[0] == 0
    db.close()
