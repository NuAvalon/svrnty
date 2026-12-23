"""The retired signup page is absent from the registration service and export kit."""

import io
import os
import sqlite3
import tempfile
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ["SATELLITE_DATA"] = tempfile.mkdtemp(prefix="satellite-landing-test-")
os.environ.setdefault("SATELLITE_MODE", "full")
os.environ["REGISTRATION_DATA"] = tempfile.mkdtemp(prefix="registration-landing-test-")

import registration  # noqa: E402
import satellite  # noqa: E402

HERE = Path(__file__).resolve().parent


def test_export_kit_omits_legacy_landing_and_keeps_kit_files(monkeypatch):
    monkeypatch.setattr(satellite, "verify_request_signature", lambda *a, **k: True)
    real_read_text = Path.read_text
    missing_compose = HERE / "self-host" / "docker-compose.yml"

    def read_text_with_export_fixture(path, *args, **kwargs):
        if path == missing_compose and not path.exists():
            return real_read_text(HERE.parent.parent / "docker-compose.yml")
        return real_read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text_with_export_fixture)
    satellite.init_db()
    fingerprint = "a" * 64
    db = sqlite3.connect(str(satellite.DB_PATH))
    try:
        db.execute(
            "INSERT OR REPLACE INTO identities (fingerprint, public_key, display_name, registered_at) VALUES (?, ?, ?, ?)",
            (fingerprint, "test-public-key", "Export Test", satellite.now_iso()),
        )
        db.commit()
    finally:
        db.close()

    response = TestClient(satellite.app).get(f"/export/{fingerprint}", headers={"X-Signature": "1:sig"})
    assert response.status_code == 200, response.text
    with zipfile.ZipFile(io.BytesIO(response.content)) as kit:
        names = kit.namelist()
    assert "landing.html" not in names
    for required in ("profile.html", "about.html", "registration.py", "Dockerfile.registration"):
        assert required in names


def test_registration_dockerfile_omits_landing_and_copies_existing_files():
    lines = (HERE / "Dockerfile.registration").read_text().splitlines()
    copy_lines = [line.strip() for line in lines if line.strip().startswith("COPY ")]
    assert copy_lines, "Dockerfile.registration copies no files"
    for line in copy_lines:
        parts = line.split()
        sources = parts[1:-1]
        assert "landing.html" not in sources
        for source in sources:
            assert (HERE / source).exists(), f"COPY source missing: {source}"


def test_registration_root_returns_404():
    response = TestClient(registration.app).get("/")
    assert response.status_code == 404


def test_about_page_has_no_root_links():
    about = (HERE / "about.html").read_text()
    assert 'href="/"' not in about
    assert 'href="https://svrnty.is' not in about
    assert 'href="http://svrnty.is' not in about


def test_legacy_landing_file_absent():
    assert not (HERE / "landing.html").exists()
