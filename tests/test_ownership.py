"""Users must only see their own projects, scans, findings and reports."""
import pytest
from fastapi.testclient import TestClient

from backend.api import app, db, _failed_logins
import backend.rate_limit as _rl

client = TestClient(app)


@pytest.fixture(autouse=True)
def _clear_rate_limits():
    _rl._store.clear()
    _failed_logins.clear()
    yield
    _rl._store.clear()
    _failed_logins.clear()


def _login(username: str = "owner_alice", password: str = "securepass123") -> dict:
    client.post("/api/auth/register", data={"username": username, "password": password})
    resp = client.post("/api/auth/login", data={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _alice_project():
    project_id = db.create_project("Secret project", "python", "/private/alice", "owner_alice")
    scan_id = db.create_scan(project_id)
    db.insert_findings(scan_id, [{
        "file": "secret.py", "line": 1, "code": "password = 'secret'",
        "scanner": "python", "rule_id": "S-HARDCODE-1", "title": "Hardcoded secret",
        "severity": "High", "severity_score": 8, "cwe": "CWE-798",
        "owasp": "A07:2021-Identification and Authentication Failures",
        "description": "secret", "raw": "{}",
    }])
    db.finish_scan(scan_id, 1, 92, False, "summary")
    return project_id, scan_id


class TestOwnership:
    def test_other_user_cannot_list_project(self):
        project_id, _ = _alice_project()
        alice, bob = _login(), _login("owner_bob")

        assert project_id in [p["id"] for p in client.get(
            "/api/projects", headers=alice).json()]
        assert project_id not in [p["id"] for p in client.get(
            "/api/projects", headers=bob).json()]

    def test_other_user_cannot_read_project_or_scan(self):
        project_id, scan_id = _alice_project()
        bob = _login("owner_bob")

        assert client.get(f"/api/projects/{project_id}", headers=bob).status_code == 404
        assert client.get(f"/api/scans/{scan_id}", headers=bob).status_code == 404

        alice = _login()
        assert client.get(f"/api/projects/{project_id}", headers=alice).status_code == 200
        assert client.get(f"/api/scans/{scan_id}", headers=alice).status_code == 200

    def test_other_user_cannot_download_report_or_run_ai(self):
        _, scan_id = _alice_project()
        bob = _login("owner_bob")

        assert client.get(f"/api/scans/{scan_id}/report", headers=bob).status_code == 404
        assert client.post(f"/api/scans/{scan_id}/ai", headers=bob).status_code == 404
        assert client.post(f"/api/scans/{scan_id}/summary", headers=bob).status_code == 404

    def test_admin_can_access_all_projects(self):
        project_id, _ = _alice_project()
        client.post("/api/auth/register", data={
            "username": "owner_admin", "password": "securepass123"})
        # Promote via the same DB file the API uses.
        import sqlite3
        conn = sqlite3.connect(db.db_path)
        conn.execute("UPDATE users SET role='admin' WHERE username='owner_admin'")
        conn.commit()
        conn.close()
        admin = _login("owner_admin")
        # _login registers again (no-op duplicate) and logs in with fresh role.
        assert client.get(f"/api/projects/{project_id}", headers=admin).status_code == 200
