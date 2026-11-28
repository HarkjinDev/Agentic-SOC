import os
import tempfile
import pytest
from pathlib import Path
# Global ASGI app created by app.main must not pollute the repository data/ directory.
_TEST_DATA = tempfile.TemporaryDirectory(prefix='agentic-soc-test-global-')
os.environ['SOC_DATA_DIR'] = _TEST_DATA.name
from fastapi.testclient import TestClient
from app.core.config import Config
from app.main import create_app

@pytest.fixture
def client(tmp_path):
    root = Path(__file__).resolve().parents[1]
    cfg = Config(root=root, data_dir=tmp_path / 'data', engine='demo', admin_token='test-admin')
    app = create_app(cfg)
    with TestClient(app) as c:
        yield c
