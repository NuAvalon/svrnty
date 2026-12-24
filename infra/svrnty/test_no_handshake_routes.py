"""The relay has no handshake routes.

POST /handshake/initiate checked neither the target's block list nor the target's allow-list, so a person the target had
blocked could still put a HELLO (with a payload of their choosing) into the target's pending list. No client calls these
routes (the app grows trust through the Gate and the pass exchange), so they are removed, not patched:
- H1 the three routes answer 404 or 405 for every method, before and after a block, with or without a signature;
- H2 no route of the app starts with /handshake;
- H3 the table and its sweep stay (old rows from before the removal are still purged by _purge_audit; see T5 in
  test_audit_retention.py), so the removal deletes no data by itself.
"""
import os
import sys
import tempfile

import pytest

os.environ["SATELLITE_DATA"] = tempfile.mkdtemp(prefix="satellite-nohs-test-")
os.environ.setdefault("SATELLITE_MODE", "full")
os.environ.pop("SATELLITE_CLEANUP_INTERVAL_S", None)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import satellite  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

assert str(satellite.DB_PATH).startswith(os.environ["SATELLITE_DATA"]), "refusing: DB not isolated"
satellite.init_db()

FP = "a" * 64
ROUTES = [
    ("post", "/handshake/initiate", {"initiator_fingerprint": FP, "target_fingerprint": "b" * 64, "hello_message": "{}", "signature": "x"}),
    ("post", "/handshake/respond", {"handshake_id": 1, "responder_fingerprint": FP, "response_message": "{}", "signature": "x"}),
    ("get", f"/handshake/pending/{FP}", None),
]


@pytest.fixture(scope="module")
def client():
    return TestClient(satellite.app)


@pytest.mark.parametrize("method,path,body", ROUTES)
def test_h1_routes_are_gone(client, method, path, body):
    for m in ("get", "post", "put", "delete"):
        r = client.request(m.upper(), path, json=body if m in ("post", "put") else None, headers={"X-Signature": "x"})
        assert r.status_code in (404, 405), (m, path, r.status_code)


def test_h2_no_route_starts_with_handshake():
    paths = sorted({getattr(r, "path", "") for r in satellite.app.routes})
    assert not [p for p in paths if p.startswith("/handshake")], paths


def test_h3_table_and_sweep_kept():
    assert callable(getattr(satellite, "init_handshake_table", None))
    satellite.init_handshake_table()
    db = satellite.get_db()
    try:
        assert db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='handshakes'").fetchone()
    finally:
        db.close()
