import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("ULTRON_DATA", str(tmp_path))
    for k in ("GEMINI_API_KEY", "ULTRON_TOKEN", "SAFE_BROWSING_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    import db, security
    db.init()
    security._hits.clear()


@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    from main import app
    return TestClient(app, headers={"X-Ultron": "1"})
