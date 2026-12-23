"""/export puts the hardened self-host compose into the kit, read from infra/svrnty/self-host/ with no stand-in."""

import io
import os
import sqlite3
import tempfile
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

os.environ["SATELLITE_DATA"] = tempfile.mkdtemp(prefix="satellite-export-compose-test-")
os.environ.setdefault("SATELLITE_MODE", "full")

import satellite  # noqa: E402

HERE = Path(__file__).resolve().parent
COMPOSE = HERE / "self-host" / "docker-compose.yml"


def _export_kit(monkeypatch):
    monkeypatch.setattr(satellite, "verify_request_signature", lambda *a, **k: True)
    satellite.init_db()
    fingerprint = "b" * 64
    db = sqlite3.connect(str(satellite.DB_PATH))
    try:
        db.execute(
            "INSERT OR REPLACE INTO identities (fingerprint, public_key, display_name, registered_at) VALUES (?, ?, ?, ?)",
            (fingerprint, "test-public-key", "Compose Test", satellite.now_iso()),
        )
        db.commit()
    finally:
        db.close()
    response = TestClient(satellite.app).get(f"/export/{fingerprint}", headers={"X-Signature": "1:sig"})
    assert response.status_code == 200, response.text
    return zipfile.ZipFile(io.BytesIO(response.content))


def test_the_compose_the_export_reads_is_in_the_repo():
    assert COMPOSE.is_file(), "the export reads self-host/docker-compose.yml: it must ship next to satellite.py"


def test_export_kit_carries_the_self_host_compose_byte_for_byte(monkeypatch):
    with _export_kit(monkeypatch) as kit:
        assert kit.read("docker-compose.yml") == COMPOSE.read_bytes()


def test_self_host_compose_keeps_its_hardening():
    text = COMPOSE.read_text()
    for service in ("satellite:", "registration:"):
        assert f"\n  {service}\n" in text, service
    # Both services: read-only root, no new privileges, every capability dropped.
    assert text.count("read_only: true") == 2
    assert text.count("no-new-privileges:true") == 2
    assert text.count("cap_drop:\n      - ALL") == 2
    # The relay fails closed without an admin key; the compose must refuse to start without one.
    assert "SATELLITE_ADMIN_KEY=${SATELLITE_ADMIN_KEY:?" in text
