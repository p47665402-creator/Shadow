"""API tests: auth, projects, targets, whitelist enforcement, scan execution, reports."""


def test_health(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["authorization_enforced"] is True


def test_register_login_me(client):
    resp = client.post("/api/auth/register", json={"username": "apitester", "password": "StrongPass123"})
    assert resp.status_code == 201
    assert resp.json()["role"] in ("admin", "analyst")
    resp = client.post("/api/auth/login", json={"username": "apitester", "password": "StrongPass123"})
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["username"] == "apitester"


def test_weak_password_rejected(client):
    resp = client.post("/api/auth/register", json={"username": "weakpw", "password": "short1"})
    assert resp.status_code == 422


def test_login_wrong_password(client):
    client.post("/api/auth/register", json={"username": "wrongpw", "password": "StrongPass123"})
    resp = client.post("/api/auth/login", json={"username": "wrongpw", "password": "NopeNope123"})
    assert resp.status_code == 401


def test_requires_token(client):
    assert client.get("/api/projects").status_code == 401


def test_project_requires_authorization_flag(client, auth_headers):
    resp = client.post("/api/projects", json={"name": "Unauthorized proj"}, headers=auth_headers)
    assert resp.status_code == 201
    pid = resp.json()["id"]
    denied = client.post(
        f"/api/projects/{pid}/targets", json={"kind": "ip", "value": "10.0.0.1"}, headers=auth_headers
    )
    assert denied.status_code == 403


def test_whitelist_blocks_unauthorized_target(client, auth_headers, authorized_project):
    resp = client.post(
        "/api/scans/network",
        json={"project_id": authorized_project, "target": "192.0.2.55", "options": {"ports": [80]}},
        headers=auth_headers,
    )
    assert resp.status_code == 403
    assert "whitelist" in resp.json()["detail"].lower()


def test_wildcard_whitelist_matches_subdomains(client, auth_headers, authorized_project):
    resp = client.post(
        f"/api/projects/{authorized_project}/targets", json={"kind": "domain", "value": "*.lab.example"}, headers=auth_headers
    )
    assert resp.status_code == 201
    from app.deps import _target_matches

    assert _target_matches("*.lab.example", "app.lab.example")
    assert _target_matches("*.lab.example", "lab.example")
    assert not _target_matches("*.lab.example", "evil.example")


def test_network_scan_authorized(client, auth_headers, authorized_project):
    resp = client.post(
        "/api/scans/network",
        json={"project_id": authorized_project, "target": "127.0.0.1", "options": {"ports": [9999, 9998]}},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "completed"
    assert body["result"]["target"] == "127.0.0.1"
    assert isinstance(body["result"]["open_ports"], list)


def test_scan_result_persisted_and_audited(client, auth_headers, authorized_project):
    client.post(
        "/api/scans/network",
        json={"project_id": authorized_project, "target": "127.0.0.1", "options": {"ports": [9999]}},
        headers=auth_headers,
    )
    scans = client.get("/api/scans", headers=auth_headers).json()
    assert any(s["module"] == "network" and s["status"] == "completed" for s in scans)
    logs = client.get("/api/audit", headers=auth_headers).json()
    actions = {log["action"] for log in logs}
    assert "scan.start" in actions and "scan.complete" in actions


def test_reports_pdf_json_csv(client, auth_headers, authorized_project):
    for fmt, media in (("pdf", "application/pdf"), ("json", "application/json"), ("csv", "text/csv")):
        resp = client.post(f"/api/reports/{authorized_project}/{fmt}", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith(media)
        assert len(resp.content) > 50
    preview = client.get(f"/api/reports/{authorized_project}/preview", headers=auth_headers).json()
    assert "executive_summary" in preview and "risk_distribution" in preview


def test_dashboard_totals(client, auth_headers, authorized_project):
    client.post(
        "/api/scans/network",
        json={"project_id": authorized_project, "target": "127.0.0.1", "options": {"ports": [9999]}},
        headers=auth_headers,
    )
    dash = client.get("/api/dashboard", headers=auth_headers).json()
    assert dash["totals"]["projects"] >= 1
    assert dash["totals"]["scans"] >= 1


def test_cross_user_isolation(client, auth_headers):
    import random
    import string

    other = "iso_" + "".join(random.choices(string.ascii_lowercase, k=8))
    client.post("/api/auth/register", json={"username": other, "password": "StrongPass123"})
    token = client.post("/api/auth/login", json={"username": other, "password": "StrongPass123"}).json()["access_token"]
    resp = client.get("/api/projects", headers={"Authorization": f"Bearer {token}"})
    assert all(p["name"] != "Lab Audit" for p in resp.json())
