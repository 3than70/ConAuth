from fastapi.testclient import TestClient

from tests.oauth_helpers import ORIGIN, csrf_token, login_admin


def test_admin_requires_password(client: TestClient) -> None:
    response = client.get("/admin")
    assert response.status_code == 200
    assert "Admin password" in response.text


def test_admin_dashboard_lists_demo_tools(client: TestClient) -> None:
    login_admin(client)
    response = client.get("/admin")
    assert response.status_code == 200
    assert "demo" in response.text
    assert "echo" in response.text
    assert "Audit log" in response.text


def test_admin_rejects_bad_password(client: TestClient) -> None:
    token = csrf_token(client)
    response = client.post(
        "/login",
        data={"password": "nope", "next": "/admin", "csrf_token": token},
        headers=ORIGIN,
    )
    assert response.status_code == 401
    assert "Invalid password" in response.text
