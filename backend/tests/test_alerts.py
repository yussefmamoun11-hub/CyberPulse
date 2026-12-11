import uuid

import pytest
from fastapi.testclient import TestClient

from app.database.session import SessionLocal
from app.main import app
from app.models.conversations_and_actions import Alert
from app.models.identity_and_assets import Asset, User


client = TestClient(app)


@pytest.fixture
def user_factory():
    created_emails = []

    def create_user():
        email = f"alert-test-{uuid.uuid4().hex}@example.com"
        password = "TestPassword123"

        register = client.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "full_name": "Alert Test User",
                "password": password,
            },
        )
        assert register.status_code == 201

        login = client.post(
            "/api/v1/auth/login",
            json={
                "email": email,
                "password": password,
            },
        )
        assert login.status_code == 200

        db = SessionLocal()
        try:
            user = db.query(User).filter(
                User.email == email
            ).first()
            user_id = user.id
        finally:
            db.close()

        created_emails.append(email)

        token = login.json()["access_token"]

        return {
            "email": email,
            "user_id": user_id,
            "headers": {
                "Authorization": f"Bearer {token}"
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
            asset_ids = [
                asset.id
                for asset in db.query(Asset).filter(
                    Asset.owner_id.in_(user_ids)
                ).all()
            ]

            if asset_ids:
                db.query(Alert).filter(
                    Alert.asset_id.in_(asset_ids)
                ).delete(synchronize_session=False)

                db.query(Asset).filter(
                    Asset.id.in_(asset_ids)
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
            "name": "Alert Test Server",
            "asset_type": "server",
            "environment": "production",
            "criticality": "high",
        },
    )

    assert response.status_code == 201
    return response.json()


@pytest.fixture
def sample_alert(authenticated_user, sample_asset):
    response = client.post(
        "/api/v1/alerts",
        headers=authenticated_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "severity": "high",
            "title": "Suspicious Activity",
            "message": "Suspicious activity detected on the server.",
        },
    )

    assert response.status_code == 201
    return response.json()


def test_create_alert(authenticated_user, sample_asset):
    response = client.post(
        "/api/v1/alerts",
        headers=authenticated_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "severity": "critical",
            "title": "Critical Security Alert",
            "message": "Critical vulnerability detected.",
        },
    )

    assert response.status_code == 201

    data = response.json()

    assert data["asset_id"] == sample_asset["id"]
    assert data["severity"] == "critical"
    assert data["title"] == "Critical Security Alert"
    assert data["is_acknowledged"] is False
    assert data["acknowledged_at"] is None


def test_create_alert_without_asset_or_finding(authenticated_user):
    response = client.post(
        "/api/v1/alerts",
        headers=authenticated_user["headers"],
        json={
            "severity": "high",
            "title": "Invalid Alert",
            "message": "This alert has no related resource.",
        },
    )

    assert response.status_code == 422


def test_create_alert_with_invalid_severity(
    authenticated_user,
    sample_asset,
):
    response = client.post(
        "/api/v1/alerts",
        headers=authenticated_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "severity": "extreme",
            "title": "Invalid Severity",
            "message": "Invalid severity test.",
        },
    )

    assert response.status_code == 422


def test_user_cannot_create_alert_for_another_users_asset(
    authenticated_user,
    second_user,
    sample_asset,
):
    response = client.post(
        "/api/v1/alerts",
        headers=second_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "severity": "high",
            "title": "Unauthorized Alert",
            "message": "This should not be allowed.",
        },
    )

    assert response.status_code == 404


def test_get_alerts(authenticated_user, sample_alert):
    response = client.get(
        "/api/v1/alerts",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert any(
        alert["id"] == sample_alert["id"]
        for alert in response.json()
    )


def test_get_alert_by_id(authenticated_user, sample_alert):
    response = client.get(
        f"/api/v1/alerts/{sample_alert['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert response.json()["id"] == sample_alert["id"]


def test_filter_alerts_by_severity(authenticated_user, sample_alert):
    response = client.get(
        "/api/v1/alerts",
        params={"severity": "high"},
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert all(
        alert["severity"] == "high"
        for alert in response.json()
    )


def test_filter_alerts_by_status(authenticated_user, sample_alert):
    response = client.get(
        "/api/v1/alerts",
        params={"status": "unacknowledged"},
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert all(
        alert["is_acknowledged"] is False
        for alert in response.json()
    )


def test_acknowledge_alert(authenticated_user, sample_alert):
    response = client.patch(
        f"/api/v1/alerts/{sample_alert['id']}/acknowledge",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200

    data = response.json()

    assert data["is_acknowledged"] is True
    assert data["acknowledged_at"] is not None


def test_acknowledged_alert_appears_in_acknowledged_filter(
    authenticated_user,
    sample_alert,
):
    acknowledge = client.patch(
        f"/api/v1/alerts/{sample_alert['id']}/acknowledge",
        headers=authenticated_user["headers"],
    )

    assert acknowledge.status_code == 200

    response = client.get(
        "/api/v1/alerts",
        params={"status": "acknowledged"},
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert any(
        alert["id"] == sample_alert["id"]
        for alert in response.json()
    )


def test_user_cannot_access_another_users_alert(
    authenticated_user,
    second_user,
    sample_alert,
):
    response = client.get(
        f"/api/v1/alerts/{sample_alert['id']}",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


def test_user_cannot_acknowledge_another_users_alert(
    authenticated_user,
    second_user,
    sample_alert,
):
    response = client.patch(
        f"/api/v1/alerts/{sample_alert['id']}/acknowledge",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


def test_alerts_require_authentication():
    response = client.get("/api/v1/alerts")
    assert response.status_code in (401, 403)