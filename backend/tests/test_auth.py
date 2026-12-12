import uuid

import pytest
from fastapi.testclient import TestClient

from app.database.session import SessionLocal
from app.main import app
from app.models.identity_and_assets import User

client = TestClient(app)


@pytest.fixture
def registered_user():
    email = f"pytest-{uuid.uuid4().hex}@example.com"
    password = "TestPassword123"

    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "full_name": "Pytest User",
            "password": password,
        },
    )

    assert response.status_code == 201

    yield {"email": email, "password": password}

    db = SessionLocal()
    try:
        db.query(User).filter(User.email == email).delete()
        db.commit()
    finally:
        db.close()


def test_register_user(registered_user):
    db = SessionLocal()
    try:
        user = db.query(User).filter(
            User.email == registered_user["email"]
        ).first()

        assert user is not None
        assert user.full_name == "Pytest User"
        assert user.hashed_password != registered_user["password"]
    finally:
        db.close()


def test_register_duplicate_email(registered_user):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": registered_user["email"],
            "full_name": "Another User",
            "password": "AnotherPassword123",
        },
    )

    assert response.status_code == 409


def test_login_success(registered_user):
    response = client.post(
        "/api/v1/auth/login",
        json=registered_user,
    )

    assert response.status_code == 200
    assert response.json()["token_type"] == "bearer"
    assert response.json()["access_token"]


def test_login_wrong_password(registered_user):
    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": registered_user["email"],
            "password": "WrongPassword123",
        },
    )

    assert response.status_code == 401


def test_get_current_user(registered_user):
    login = client.post(
        "/api/v1/auth/login",
        json=registered_user,
    )

    token = login.json()["access_token"]

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    assert response.json()["email"] == registered_user["email"]
    assert response.json()["role"] == "analyst"
    assert "hashed_password" not in response.json()


def test_get_current_user_without_token():
    response = client.get("/api/v1/auth/me")
    assert response.status_code in (401, 403)

def test_invalid_token_is_rejected():
    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer definitely-not-a-valid-token"},
    )
    assert response.status_code == 401


def test_update_profile(registered_user):
    login = client.post("/api/v1/auth/login", json=registered_user)
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    response = client.patch(
        "/api/v1/users/me",
        headers=headers,
        json={"full_name": "Updated Pytest User"},
    )

    assert response.status_code == 200
    assert response.json()["full_name"] == "Updated Pytest User"
    assert "hashed_password" not in response.json()


def test_update_password(registered_user):
    login = client.post("/api/v1/auth/login", json=registered_user)
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    response = client.patch(
        "/api/v1/users/me/password",
        headers=headers,
        json={
            "current_password": registered_user["password"],
            "new_password": "NewTestPassword456",
        },
    )
    assert response.status_code == 200

    old_login = client.post("/api/v1/auth/login", json=registered_user)
    assert old_login.status_code == 401

    new_login = client.post(
        "/api/v1/auth/login",
        json={
            "email": registered_user["email"],
            "password": "NewTestPassword456",
        },
    )
    assert new_login.status_code == 200
