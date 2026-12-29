"""Shared pytest fixtures for the SentinelOps test suite.

An isolated temporary SQLite database is wired up *before* the Flask app is
imported, so tests never touch a developer's real ``sentinelops.db`` and never
make outbound VirusTotal calls (the key is forced empty -> no-key fallback).
"""

import os
import tempfile
from pathlib import Path

import pytest

_TMP_DIR = tempfile.mkdtemp(prefix="sentinelops-test-")
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_TMP_DIR, 'test.db').as_posix()}"
os.environ["VIRUSTOTAL_API_KEY"] = ""  # force the safe no-key enrichment path

from app import alert_from_payload, app as flask_app  # noqa: E402
from database import db  # noqa: E402
from generate_alerts import build_alert  # noqa: E402

SEED_COUNT = 5


@pytest.fixture()
def app():
    """Provide the Flask app with a freshly seeded, isolated database."""
    with flask_app.app_context():
        db.drop_all()
        db.create_all()
        for index in range(1, SEED_COUNT + 1):
            payload = build_alert(index, alert_id=f"ALERT-TEST-{index:04d}")
            db.session.add(alert_from_payload(payload))
        db.session.commit()
    return flask_app


@pytest.fixture()
def client(app):
    """A Flask test client bound to the seeded app."""
    return app.test_client()


@pytest.fixture()
def alert_id():
    """The first seeded alert id, present in every test database."""
    return "ALERT-TEST-0001"
