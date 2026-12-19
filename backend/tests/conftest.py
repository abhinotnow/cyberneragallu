import os
import sys
import tempfile
import time
from pathlib import Path

import pytest

# Isolated data dir + no external services unless a test opts in.
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="cyberneragallu-test-")
for var in ("LLM_API_KEY", "TRIAGE_API_KEY", "MOBSF_URL", "MOBSF_API_KEY", "GOOGLE_PLAY_FORCE_FAIL"):
    os.environ.pop(var, None)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app import google_play  # noqa: E402
from app.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from tests.fixtures.build_apks import build_all  # noqa: E402

settings.llm_api_key = ""
settings.triage_api_key = ""
settings.virustotal_api_key = ""
settings.hybrid_analysis_api_key = ""
settings.mobsf_url = ""
settings.mobsf_api_key = ""


@pytest.fixture(scope="session")
def apks():
    return build_all()


@pytest.fixture()
def client():
    return TestClient(app)


class GoogleCalls:
    def __init__(self):
        self.app_calls = []
        self.search_calls = []


@pytest.fixture(autouse=True)
def no_network_google(monkeypatch):
    """Default: any Google Play call fails loudly and is recorded. Tests install fakes as needed."""
    calls = GoogleCalls()

    def forbidden_app(pkg, **kw):
        calls.app_calls.append(pkg)
        raise RuntimeError("network disabled in tests")

    def forbidden_search(q, **kw):
        calls.search_calls.append(q)
        raise RuntimeError("network disabled in tests")

    monkeypatch.setattr(google_play, "gp_app", forbidden_app)
    monkeypatch.setattr(google_play, "gp_search", forbidden_search)
    return calls


def upload(client, path: Path, google: bool):
    with open(path, "rb") as fh:
        r = client.post("/api/analyze", files={"file": (path.name, fh, "application/vnd.android.package-archive")},
                        data={"google_verification": "true" if google else "false"})
    return r


def wait(client, analysis_id: str, timeout: float = 60):
    end = time.time() + timeout
    while time.time() < end:
        r = client.get(f"/api/analyze/{analysis_id}")
        assert r.status_code == 200
        body = r.json()
        if body["status"] == "failed" or (body["status"] == "completed" and body.get("ai_status") != "pending"):
            return body
        time.sleep(0.2)
    raise AssertionError("analysis did not finish in time")
