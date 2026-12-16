import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("DATABASE_URL", "sqlite:///./test_suite.db")
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-ci-only")

import pytest
from fastapi.testclient import TestClient

from app.database import Base, engine
from app.main import app


@pytest.fixture(scope="session", autouse=True)
def _db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
    if os.path.exists("./test_suite.db"):
        os.remove("./test_suite.db")


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def auth_headers(client):
    import random
    import string

    username = "user_" + "".join(random.choices(string.ascii_lowercase, k=8))
    client.post("/api/auth/register", json={"username": username, "password": "StrongPass123"})
    resp = client.post("/api/auth/login", json={"username": username, "password": "StrongPass123"})
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def authorized_project(client, auth_headers):
    resp = client.post(
        "/api/projects",
        json={"name": "Lab Audit", "authorized": True, "authorization_ref": "AUTH-TEST-001"},
        headers=auth_headers,
    )
    project_id = resp.json()["id"]
    client.post(f"/api/projects/{project_id}/targets", json={"kind": "ip", "value": "127.0.0.1"}, headers=auth_headers)
    client.post(f"/api/projects/{project_id}/targets", json={"kind": "domain", "value": "localhost"}, headers=auth_headers)
    return project_id
