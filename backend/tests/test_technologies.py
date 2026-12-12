
import uuid

import pytest
from fastapi.testclient import TestClient

from app.database.session import SessionLocal
from app.main import app
from app.models.identity_and_assets import (
    Asset,
    SoftwareVersion,
    Technology,
    User,
)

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
                "full_name": "Technology Test User",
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
            asset_ids = [
                asset.id
                for asset in db.query(Asset.id).filter(
                    Asset.owner_id.in_(user_ids)
                ).all()
            ]

            if asset_ids:
                db.query(SoftwareVersion).filter(
                    SoftwareVersion.asset_id.in_(asset_ids)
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
            "name": "Technology Test Server",
            "asset_type": "server",
            "environment": "staging",
            "criticality": "high",
        },
    )
    assert response.status_code == 201
    return response.json()


@pytest.fixture
def technology_factory(authenticated_user):
    created_ids = []

    def create_technology():
        name = f"Test Technology {uuid.uuid4().hex}"

        response = client.post(
            "/api/v1/technologies",
            headers=authenticated_user["headers"],
            json={
                "name": name,
                "vendor": "Test Vendor",
                "category": "web_server",
                "cpe_prefix": "cpe:/a:test:technology",
            },
        )
        assert response.status_code == 201

        created_ids.append(response.json()["id"])
        return response.json()

    yield create_technology

    db = SessionLocal()
    try:
        if created_ids:
            db.query(SoftwareVersion).filter(
                SoftwareVersion.technology_id.in_(created_ids)
            ).delete(synchronize_session=False)

            db.query(Technology).filter(
                Technology.id.in_(created_ids)
            ).delete(synchronize_session=False)

        db.commit()
    finally:
        db.close()


@pytest.fixture
def sample_technology(technology_factory):
    return technology_factory()


@pytest.fixture
def sample_software_version(
    authenticated_user,
    sample_asset,
    sample_technology,
):
    response = client.post(
        "/api/v1/software-versions",
        headers=authenticated_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "technology_id": sample_technology["id"],
            "version": "1.0.0",
            "cpe": "cpe:/a:test:technology:1.0.0",
            "install_path": "/usr/local/test",
        },
    )
    assert response.status_code == 201
    return response.json()


# ==================== TECHNOLOGY TESTS ====================

def test_create_technology(authenticated_user, technology_factory):
    technology = technology_factory()

    assert technology["name"].startswith("Test Technology")
    assert technology["vendor"] == "Test Vendor"
    assert technology["category"] == "web_server"


def test_create_duplicate_technology(
    authenticated_user,
    sample_technology,
):
    response = client.post(
        "/api/v1/technologies",
        headers=authenticated_user["headers"],
        json={
            "name": sample_technology["name"],
            "vendor": "Another Vendor",
            "category": "database",
        },
    )

    assert response.status_code == 409


def test_get_technologies(authenticated_user, sample_technology):
    response = client.get(
        "/api/v1/technologies",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert any(
        item["id"] == sample_technology["id"]
        for item in response.json()
    )


def test_get_technology_by_id(authenticated_user, sample_technology):
    response = client.get(
        f"/api/v1/technologies/{sample_technology['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert response.json()["id"] == sample_technology["id"]


def test_update_technology(authenticated_user, sample_technology):
    updated_name = f"{sample_technology['name']}-Updated"

    response = client.put(
        f"/api/v1/technologies/{sample_technology['id']}",
        headers=authenticated_user["headers"],
        json={
            "name": updated_name,
            "vendor": "Updated Vendor",
            "category": "database",
            "cpe_prefix": "cpe:/a:updated:technology",
        },
    )

    assert response.status_code == 200
    assert response.json()["name"] == updated_name
    assert response.json()["vendor"] == "Updated Vendor"


def test_patch_technology_updates_only_supplied_fields(
    authenticated_user,
    sample_technology,
):
    response = client.patch(
        f"/api/v1/technologies/{sample_technology['id']}",
        headers=authenticated_user["headers"],
        json={"vendor": "Patched Vendor"},
    )

    assert response.status_code == 200, response.text
    assert response.json()["vendor"] == "Patched Vendor"
    assert response.json()["name"] == sample_technology["name"]
    assert response.json()["category"] == sample_technology["category"]


def test_patch_technology_rejects_empty_update(
    authenticated_user,
    sample_technology,
):
    response = client.patch(
        f"/api/v1/technologies/{sample_technology['id']}",
        headers=authenticated_user["headers"],
        json={},
    )

    assert response.status_code == 422


def test_delete_technology(authenticated_user, sample_technology):
    response = client.delete(
        f"/api/v1/technologies/{sample_technology['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 204

    check = client.get(
        f"/api/v1/technologies/{sample_technology['id']}",
        headers=authenticated_user["headers"],
    )
    assert check.status_code == 404


def test_cannot_delete_technology_with_versions(
    authenticated_user,
    sample_technology,
    sample_software_version,
):
    response = client.delete(
        f"/api/v1/technologies/{sample_technology['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 409


def test_technologies_require_authentication():
    response = client.get("/api/v1/technologies")
    assert response.status_code in (401, 403)



# ==================== ASSET-TECHNOLOGY ASSOCIATION TESTS ====================

def test_add_asset_technology(
    authenticated_user,
    sample_asset,
    sample_technology,
):
    response = client.post(
        f"/api/v1/assets/{sample_asset['id']}/technologies",
        headers=authenticated_user["headers"],
        json={
            "technology_id": sample_technology["id"],
            "version": "1.2.3",
            "cpe": "cpe:/a:test:technology:1.2.3",
            "install_path": "/opt/test-technology",
        },
    )

    assert response.status_code == 201
    payload = response.json()
    assert payload["asset_id"] == sample_asset["id"]
    assert payload["technology_id"] == sample_technology["id"]
    assert payload["version"] == "1.2.3"


def test_get_asset_technologies(
    authenticated_user,
    sample_asset,
    sample_technology,
):
    created = client.post(
        f"/api/v1/assets/{sample_asset['id']}/technologies",
        headers=authenticated_user["headers"],
        json={
            "technology_id": sample_technology["id"],
            "version": "2.4.0",
        },
    )
    assert created.status_code == 201

    response = client.get(
        f"/api/v1/assets/{sample_asset['id']}/technologies",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["technology_id"] == sample_technology["id"]


def test_add_duplicate_asset_technology_returns_conflict(
    authenticated_user,
    sample_asset,
    sample_technology,
):
    url = f"/api/v1/assets/{sample_asset['id']}/technologies"
    payload = {
        "technology_id": sample_technology["id"],
        "version": "1.0.0",
    }

    first = client.post(
        url,
        headers=authenticated_user["headers"],
        json=payload,
    )
    second = client.post(
        url,
        headers=authenticated_user["headers"],
        json=payload,
    )

    assert first.status_code == 201
    assert second.status_code == 409


def test_remove_asset_technology_removes_all_associated_versions(
    authenticated_user,
    sample_asset,
    sample_technology,
):
    url = f"/api/v1/assets/{sample_asset['id']}/technologies"
    for version in ("1.0.0", "2.0.0"):
        response = client.post(
            url,
            headers=authenticated_user["headers"],
            json={
                "technology_id": sample_technology["id"],
                "version": version,
            },
        )
        assert response.status_code == 201

    deleted = client.delete(
        f"{url}/{sample_technology['id']}",
        headers=authenticated_user["headers"],
    )
    assert deleted.status_code == 204

    listed = client.get(
        url,
        headers=authenticated_user["headers"],
    )
    assert listed.status_code == 200
    assert listed.json() == []


def test_user_cannot_add_technology_to_another_users_asset(
    authenticated_user,
    second_user,
    sample_asset,
    sample_technology,
):
    response = client.post(
        f"/api/v1/assets/{sample_asset['id']}/technologies",
        headers=second_user["headers"],
        json={
            "technology_id": sample_technology["id"],
            "version": "1.0.0",
        },
    )

    assert response.status_code == 404


def test_user_cannot_list_another_users_asset_technologies(
    authenticated_user,
    second_user,
    sample_asset,
):
    response = client.get(
        f"/api/v1/assets/{sample_asset['id']}/technologies",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


def test_user_cannot_remove_another_users_asset_technology(
    authenticated_user,
    second_user,
    sample_asset,
    sample_technology,
):
    created = client.post(
        f"/api/v1/assets/{sample_asset['id']}/technologies",
        headers=authenticated_user["headers"],
        json={
            "technology_id": sample_technology["id"],
            "version": "1.0.0",
        },
    )
    assert created.status_code == 201

    response = client.delete(
        f"/api/v1/assets/{sample_asset['id']}/technologies/{sample_technology['id']}",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


# ==================== SOFTWARE VERSION TESTS ====================

def test_create_software_version(
    authenticated_user,
    sample_asset,
    sample_technology,
):
    response = client.post(
        "/api/v1/software-versions",
        headers=authenticated_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "technology_id": sample_technology["id"],
            "version": "2.0.0",
            "cpe": "cpe:/a:test:technology:2.0.0",
            "install_path": "/opt/test",
        },
    )

    assert response.status_code == 201
    assert response.json()["version"] == "2.0.0"
    assert response.json()["asset_id"] == sample_asset["id"]


def test_create_software_version_with_invalid_asset(
    authenticated_user,
    sample_technology,
):
    response = client.post(
        "/api/v1/software-versions",
        headers=authenticated_user["headers"],
        json={
            "asset_id": 999999,
            "technology_id": sample_technology["id"],
            "version": "1.0.0",
        },
    )

    assert response.status_code == 404


def test_create_software_version_with_invalid_technology(
    authenticated_user,
    sample_asset,
):
    response = client.post(
        "/api/v1/software-versions",
        headers=authenticated_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "technology_id": 999999,
            "version": "1.0.0",
        },
    )

    assert response.status_code == 404


def test_get_software_versions(
    authenticated_user,
    sample_software_version,
):
    response = client.get(
        "/api/v1/software-versions",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert any(
        item["id"] == sample_software_version["id"]
        for item in response.json()
    )


def test_get_software_version_by_id(
    authenticated_user,
    sample_software_version,
):
    response = client.get(
        f"/api/v1/software-versions/{sample_software_version['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert response.json()["id"] == sample_software_version["id"]


def test_update_software_version(
    authenticated_user,
    sample_software_version,
    sample_asset,
    sample_technology,
):
    response = client.put(
        f"/api/v1/software-versions/{sample_software_version['id']}",
        headers=authenticated_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "technology_id": sample_technology["id"],
            "version": "3.0.0",
            "cpe": "cpe:/a:test:technology:3.0.0",
            "install_path": "/opt/updated",
        },
    )

    assert response.status_code == 200
    assert response.json()["version"] == "3.0.0"


def test_patch_software_version_updates_only_supplied_fields(
    authenticated_user,
    sample_software_version,
):
    response = client.patch(
        f"/api/v1/software-versions/{sample_software_version['id']}",
        headers=authenticated_user["headers"],
        json={"version": "2.4.99"},
    )

    assert response.status_code == 200, response.text
    assert response.json()["version"] == "2.4.99"
    assert response.json()["asset_id"] == sample_software_version["asset_id"]
    assert response.json()["technology_id"] == sample_software_version["technology_id"]


def test_patch_software_version_rejects_other_users_asset(
    authenticated_user,
    second_user,
    sample_software_version,
):
    other_asset = client.post(
        "/api/v1/assets",
        headers=second_user["headers"],
        json={
            "name": "Patch Ownership Test Asset",
            "asset_type": "server",
        },
    )
    assert other_asset.status_code == 201

    response = client.patch(
        f"/api/v1/software-versions/{sample_software_version['id']}",
        headers=authenticated_user["headers"],
        json={"asset_id": other_asset.json()["id"]},
    )

    assert response.status_code == 404


def test_delete_software_version(
    authenticated_user,
    sample_software_version,
):
    response = client.delete(
        f"/api/v1/software-versions/{sample_software_version['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 204

    check = client.get(
        f"/api/v1/software-versions/{sample_software_version['id']}",
        headers=authenticated_user["headers"],
    )
    assert check.status_code == 404


def test_user_cannot_access_another_users_software_version(
    authenticated_user,
    second_user,
    sample_software_version,
):
    response = client.get(
        f"/api/v1/software-versions/{sample_software_version['id']}",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


def test_user_cannot_create_version_for_another_users_asset(
    authenticated_user,
    second_user,
    sample_asset,
    sample_technology,
):
    response = client.post(
        "/api/v1/software-versions",
        headers=second_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "technology_id": sample_technology["id"],
            "version": "1.0.0",
        },
    )

    assert response.status_code == 404


def test_user_cannot_update_version_to_another_users_asset(
    authenticated_user,
    second_user,
    sample_software_version,
    sample_asset,
    sample_technology,
):
    other_asset_response = client.post(
        "/api/v1/assets",
        headers=second_user["headers"],
        json={
            "name": "Another User Server",
            "asset_type": "server",
        },
    )
    assert other_asset_response.status_code == 201

    other_asset_id = other_asset_response.json()["id"]

    response = client.put(
        f"/api/v1/software-versions/{sample_software_version['id']}",
        headers=authenticated_user["headers"],
        json={
            "asset_id": other_asset_id,
            "technology_id": sample_technology["id"],
            "version": "5.0.0",
        },
    )

    assert response.status_code == 404


def test_software_versions_require_authentication():
    response = client.get("/api/v1/software-versions")
    assert response.status_code in (401, 403)
