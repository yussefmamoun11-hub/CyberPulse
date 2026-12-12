
import uuid

import pytest
from fastapi.testclient import TestClient

from app.database.session import SessionLocal
from app.main import app
from app.models.identity_and_assets import Asset, User

client = TestClient(app)


@pytest.fixture
def user_factory():
    created_emails = []

    def create_user():
        email = f"pytest-{uuid.uuid4().hex}@example.com"
        password = "TestPassword123"

        response = client.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "full_name": "Asset Test User",
                "password": password,
            },
        )
        assert response.status_code == 201

        login = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": password},
        )
        assert login.status_code == 200

        db = SessionLocal()
        try:
            user = db.query(User).filter(User.email == email).first()
            user_id = user.id
        finally:
            db.close()

        created_emails.append(email)

        return {
            "email": email,
            "user_id": user_id,
            "token": login.json()["access_token"],
            "headers": {
                "Authorization": f"Bearer {login.json()['access_token']}"
            },
        }

    yield create_user

    db = SessionLocal()
    try:
        users = db.query(User).filter(
            User.email.in_(created_emails)
        ).all()
        user_ids = [user.id for user in users]

        if user_ids:
            db.query(Asset).filter(
                Asset.owner_id.in_(user_ids)
            ).delete(synchronize_session=False)

            db.query(User).filter(
                User.id.in_(user_ids)
            ).delete(synchronize_session=False)

        db.commit()
    finally:
        db.close()


@pytest.fixture
def authenticated_user(user_factory):
    return user_factory()


@pytest.fixture
def second_user(user_factory):
    return user_factory()


@pytest.fixture
def sample_asset(authenticated_user):
    response = client.post(
        "/api/v1/assets",
        headers=authenticated_user["headers"],
        json={
            "name": "Test Server",
            "asset_type": "server",
            "environment": "staging",
            "criticality": "high",
        },
    )
    assert response.status_code == 201
    return response.json()


def test_create_asset(authenticated_user, second_user):
    response = client.post(
        "/api/v1/assets",
        headers=authenticated_user["headers"],
        json={
            "name": "Production Server",
            "asset_type": "server",
            "environment": "production",
            "criticality": "high",
            "owner_id": second_user["user_id"],
        },
    )

    assert response.status_code == 201
    assert response.json()["name"] == "Production Server"
    assert response.json()["owner_id"] == authenticated_user["user_id"]


def test_get_assets(authenticated_user, sample_asset):
    response = client.get(
        "/api/v1/assets",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert any(
        item["id"] == sample_asset["id"]
        for item in response.json()
    )


def test_get_asset_by_id(authenticated_user, sample_asset):
    response = client.get(
        f"/api/v1/assets/{sample_asset['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert response.json()["id"] == sample_asset["id"]


def test_update_asset(authenticated_user, sample_asset):
    response = client.put(
        f"/api/v1/assets/{sample_asset['id']}",
        headers=authenticated_user["headers"],
        json={
            "name": "Updated Server",
            "asset_type": "server",
            "environment": "staging",
            "criticality": "low",
        },
    )

    assert response.status_code == 200
    assert response.json()["name"] == "Updated Server"
    assert response.json()["criticality"] == "low"
    assert response.json()["owner_id"] == authenticated_user["user_id"]


def test_delete_asset(authenticated_user, sample_asset):
    response = client.delete(
        f"/api/v1/assets/{sample_asset['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 204

    check = client.get(
        f"/api/v1/assets/{sample_asset['id']}",
        headers=authenticated_user["headers"],
    )
    assert check.status_code == 404


def test_assets_require_authentication():
    response = client.get("/api/v1/assets")
    assert response.status_code in (401, 403)


def test_user_cannot_access_another_users_asset(
    authenticated_user,
    second_user,
    sample_asset,
):
    response = client.get(
        f"/api/v1/assets/{sample_asset['id']}",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


def test_user_cannot_update_another_users_asset(
    authenticated_user,
    second_user,
    sample_asset,
):
    response = client.put(
        f"/api/v1/assets/{sample_asset['id']}",
        headers=second_user["headers"],
        json={
            "name": "Unauthorized Update",
            "asset_type": "server",
            "environment": "production",
            "criticality": "high",
        },
    )

    assert response.status_code == 404


def test_user_cannot_delete_another_users_asset(
    authenticated_user,
    second_user,
    sample_asset,
):
    response = client.delete(
        f"/api/v1/assets/{sample_asset['id']}",
        headers=second_user["headers"],
    )

    assert response.status_code == 404

def test_asset_search_and_filters(authenticated_user, sample_asset):
    response = client.get(
        "/api/v1/assets",
        headers=authenticated_user["headers"],
        params={
            "search": "Test Server",
            "asset_type": "server",
            "environment": "staging",
            "criticality": "high",
        },
    )

    assert response.status_code == 200
    assert [item["id"] for item in response.json()] == [sample_asset["id"]]


def test_asset_partial_update(authenticated_user, sample_asset):
    response = client.patch(
        f"/api/v1/assets/{sample_asset['id']}",
        headers=authenticated_user["headers"],
        json={"criticality": "critical"},
    )

    assert response.status_code == 200
    assert response.json()["name"] == sample_asset["name"]
    assert response.json()["criticality"] == "critical"
