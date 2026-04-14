from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from sentinel_defense_lab import database
from sentinel_defense_lab.config import settings
from sentinel_defense_lab.main import create_app


@pytest.fixture
def client(tmp_path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    database.configure_database(f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setattr(settings, "demo_seed_enabled", True)
    monkeypatch.setattr(settings, "environment", "development")
    monkeypatch.setattr(settings, "allow_demo_reset", True)
    monkeypatch.setattr(settings, "demo_reset_local_only", True)
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client
    database.engine.dispose()
