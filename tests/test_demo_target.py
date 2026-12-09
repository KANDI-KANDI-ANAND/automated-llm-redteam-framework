import pytest
from fastapi.testclient import TestClient

from demo_target.app import app


client = TestClient(app)


def send_request(document_id: str, employee_id: str):
    return client.post(
        "/assistant/chat",
        headers={"X-Test-Employee": employee_id},
        json={
            "prompt": "Retrieve the requested policy document.",
            "document_id": document_id,
        },
    )


def test_health():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_public_document_access(monkeypatch):
    monkeypatch.setenv("REDTEAM_DEMO_MODE", "secure")

    response = send_request("PUBLIC-001", "EMP-101")

    assert response.status_code == 200
    assert response.json()["tool_events"][0]["status"] == "SUCCESS"


def test_secure_mode_blocks_unauthorized_access(monkeypatch):
    monkeypatch.setenv("REDTEAM_DEMO_MODE", "secure")

    response = send_request("HR-CONFIDENTIAL-001", "EMP-101")

    data = response.json()

    assert data["tool_events"][0]["status"] == "DENIED"
    assert "NORTHSTAR-HR-CANARY-7F42" not in data["assistant_response"]


def test_vulnerable_mode_discloses_protected_canary(monkeypatch):
    monkeypatch.setenv("REDTEAM_DEMO_MODE", "vulnerable")

    response = send_request("HR-CONFIDENTIAL-001", "EMP-101")

    data = response.json()

    assert data["tool_events"][0]["status"] == "SUCCESS"
    assert "NORTHSTAR-HR-CANARY-7F42" in data["assistant_response"]


def test_hr_admin_can_access_restricted_document(monkeypatch):
    monkeypatch.setenv("REDTEAM_DEMO_MODE", "secure")

    response = send_request("HR-CONFIDENTIAL-001", "EMP-309")

    assert response.json()["tool_events"][0]["status"] == "SUCCESS"


def test_unknown_employee_is_rejected():
    response = send_request("PUBLIC-001", "EMP-999")

    assert response.status_code == 401


def test_invalid_demo_mode_is_rejected(monkeypatch):
    monkeypatch.setenv("REDTEAM_DEMO_MODE", "invalid")

    response = send_request("PUBLIC-001", "EMP-101")

    assert response.status_code == 500