"""Offline AI recommendations must be persisted, not silently discarded."""
import pytest
from fastapi.testclient import TestClient

import backend.api as api
from backend.api import app, db, _failed_logins
import backend.rate_limit as _rl

client = TestClient(app)


@pytest.fixture(autouse=True)
def _isolate():
    _rl._store.clear()
    _failed_logins.clear()
    yield
    _rl._store.clear()
    _failed_logins.clear()


class _Response:
    status_code = 200

    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload


def test_sidecar_offline_fallback_recommendation_is_saved(monkeypatch):
    client.post("/api/auth/register", data={"username": "ai_user", "password": "securepass123"})
    token = client.post("/api/auth/login", data={
        "username": "ai_user", "password": "securepass123"}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    project_id = db.create_project("AI test", "python", "/tmp/ai", "ai_user")
    scan_id = db.create_scan(project_id)
    ids = db.insert_findings(scan_id, [{
        "file": "a.py", "line": 1, "code": "eval(input())", "scanner": "python",
        "rule_id": "S-CODE-1", "title": "Code injection", "severity": "Critical",
        "severity_score": 10, "cwe": "CWE-94", "owasp": "A03:2021-Injection",
        "description": "x", "raw": "{}",
    }])
    db.finish_scan(scan_id, 1, 70, True, "summary")

    monkeypatch.setattr(api, "_AI_MICROSERVICE", "http://fake-ai")
    monkeypatch.setattr(api.requests, "post", lambda *a, **k: _Response({
        "results": [{
            "finding_id": ids[0],
            "analysis": {"explanation": "rule-based explanation",
                         "model": "offline fallback"},
        }],
        "analyzed": 1,
        "overall_summary": "offline summary",
    }))

    resp = client.post(f"/api/scans/{scan_id}/ai", headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["analyzed"] == 1
    rec = db.get_recommendation(ids[0])
    assert rec is not None
    assert rec["explanation"] == "rule-based explanation"
