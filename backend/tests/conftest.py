import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


@pytest.fixture()
def app_client(tmp_path, monkeypatch):
    monkeypatch.setenv("CASCADE_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CASCADE_DRY_RUN", "1")
    monkeypatch.setenv("CASCADE_NO_LOOP", "1")
    import importlib

    import cascade.config as cfg

    importlib.reload(cfg)
    # modules hold a reference to the settings object: refresh it everywhere
    for name in list(sys.modules):
        mod = sys.modules[name]
        if name.startswith("cascade.") and hasattr(mod, "settings"):
            mod.settings = cfg.settings
    from fastapi.testclient import TestClient

    from cascade import db
    from cascade.auth import set_admin
    from cascade.main import create_app

    db.init_engine(f"sqlite:///{tmp_path / 't.db'}")
    app = create_app(start_background=False)
    with db.session_scope() as s:
        set_admin(s, "admin", "secret-password")
    c = TestClient(app)
    r = c.post("/api/login", json={"login": "admin", "password": "secret-password"})
    assert r.status_code == 200, r.text
    yield c
    os.environ.pop("CASCADE_DRY_RUN", None)
