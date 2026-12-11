import uuid

import pytest
from fastapi.testclient import TestClient

from app.database.session import SessionLocal
from app.main import app
from app.models.identity_and_assets import Asset, SoftwareVersion, User
from app.models.vulnerabilities_and_findings import (
    Evidence,
    Finding,
    Vulnerability,
)

client = TestClient(app)


@pytest.fixture
def user_factory():
    created_emails = []

    def create_user():
        email = f"evidence-{uuid.uuid4().hex}@example.com"
        password = "TestPassword123"

        response = client.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "full_name": "Evidence Test User",
                "password": password,
            },
        )
        assert response.status_code == 201, response.text

        login = client.post(
            "/api/v1/auth/login",
            json={
                "email": email,
                "password": password,
            },
        )
        assert login.status_code == 200, login.text

        db = SessionLocal()
        try:
            user = db.query(User).filter(
                User.email == email
            ).first()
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
                item[0]
                for item in db.query(Asset.id).filter(
                    Asset.owner_id.in_(user_ids)
                ).all()
            ]

            if asset_ids:
                finding_ids = [
                    item[0]
                    for item in db.query(Finding.id).filter(
                        Finding.asset_id.in_(asset_ids)
                    ).all()
                ]

                if finding_ids:
                    db.query(Evidence).filter(
                        Evidence.finding_id.in_(finding_ids)
                    ).delete(synchronize_session=False)

                    db.query(Finding).filter(
                        Finding.id.in_(finding_ids)
                    ).delete(synchronize_session=False)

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
            "name": f"Evidence Server {uuid.uuid4().hex}",
            "asset_type": "server",
            "environment": "staging",
            "criticality": "high",
        },
    )

    assert response.status_code == 201, response.text
    return response.json()


@pytest.fixture
def sample_vulnerability(authenticated_user):
    response = client.post(
        "/api/v1/vulnerabilities",
        headers=authenticated_user["headers"],
        json={
            "cve_id": f"CVE-2026-{uuid.uuid4().hex[:8]}",
            "title": "Evidence Test Vulnerability",
            "description": "Created for Evidence testing.",
            "severity": "high",
            "cvss_score": 8.5,
            "affected_cpes": ["cpe:/a:test:product"],
            "references": ["https://example.com/reference"],
        },
    )

    assert response.status_code == 201, response.text
    return response.json()


@pytest.fixture
def sample_finding(
    authenticated_user,
    sample_asset,
    sample_vulnerability,
):
    response = client.post(
        "/api/v1/findings",
        headers=authenticated_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "vulnerability_id": sample_vulnerability["id"],
            "status": "open",
            "confidence_score": 0.95,
            "applicability_reason": "Affected software detected.",
        },
    )

    assert response.status_code == 201, response.text
    return response.json()


@pytest.fixture
def evidence_factory(authenticated_user, sample_finding):
    created_ids = []

    def create_evidence(**overrides):
        payload = {
            "finding_id": sample_finding["id"],
            "evidence_type": "config_snippet",
            "source_tool": "Nmap",
            "raw_data": "Port 443 detected with vulnerable configuration.",
            "structured_data": {
                "port": 443,
                "protocol": "https",
                "scanner": "Nmap",
            },
        }

        payload.update(overrides)

        response = client.post(
            f"/api/v1/findings/{sample_finding['id']}/evidence",
            headers=authenticated_user["headers"],
            json=payload,
        )

        assert response.status_code == 201, response.text

        created_ids.append(response.json()["id"])
        return response.json()

    yield create_evidence

    db = SessionLocal()
    try:
        if created_ids:
            db.query(Evidence).filter(
                Evidence.id.in_(created_ids)
            ).delete(synchronize_session=False)

            db.commit()
    finally:
        db.close()


# ==================== EVIDENCE TESTS ====================

def test_create_evidence(evidence_factory, sample_finding):
    evidence = evidence_factory()

    assert evidence["finding_id"] == sample_finding["id"]
    assert evidence["evidence_type"] == "config_snippet"
    assert evidence["source_tool"] == "Nmap"
    assert evidence["raw_data"] != ""
    assert evidence["structured_data"]["port"] == 443
    assert evidence["id"] is not None
    assert evidence["collected_at"] is not None


def test_get_finding_evidence(
    authenticated_user,
    evidence_factory,
    sample_finding,
):
    evidence = evidence_factory()

    response = client.get(
        f"/api/v1/findings/{sample_finding['id']}/evidence",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert any(
        item["id"] == evidence["id"]
        for item in response.json()
    )


def test_get_evidence_by_id(authenticated_user, evidence_factory):
    evidence = evidence_factory()

    response = client.get(
        f"/api/v1/evidence/{evidence['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert response.json()["id"] == evidence["id"]
    assert response.json()["source_tool"] == "Nmap"


def test_evidence_preserves_source_and_structured_data(
    authenticated_user,
    evidence_factory,
):
    evidence = evidence_factory(
        source_tool="OpenVAS",
        raw_data="Original scanner output",
        structured_data={
            "scanner_id": "scan-123",
            "references": ["CVE-2026-1234"],
        },
    )

    response = client.get(
        f"/api/v1/evidence/{evidence['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert response.json()["source_tool"] == "OpenVAS"
    assert response.json()["raw_data"] == "Original scanner output"
    assert response.json()["structured_data"]["scanner_id"] == "scan-123"
    assert response.json()["structured_data"]["references"] == [
        "CVE-2026-1234"
    ]


def test_create_evidence_for_invalid_finding(authenticated_user):
    response = client.post(
        "/api/v1/findings/999999/evidence",
        headers=authenticated_user["headers"],
        json={
            "finding_id": 999999,
            "evidence_type": "log",
            "raw_data": "Test evidence",
        },
    )

    assert response.status_code == 404


def test_create_evidence_with_mismatched_finding_id(
    authenticated_user,
    sample_finding,
):
    response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/evidence",
        headers=authenticated_user["headers"],
        json={
            "finding_id": 999999,
            "evidence_type": "log",
            "raw_data": "Test evidence",
        },
    )

    assert response.status_code == 422


def test_user_cannot_access_another_users_evidence(
    second_user,
    evidence_factory,
):
    evidence = evidence_factory()

    response = client.get(
        f"/api/v1/evidence/{evidence['id']}",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


def test_user_cannot_add_evidence_to_another_users_finding(
    second_user,
    sample_finding,
):
    response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/evidence",
        headers=second_user["headers"],
        json={
            "finding_id": sample_finding["id"],
            "evidence_type": "log",
            "raw_data": "Unauthorized evidence",
        },
    )

    assert response.status_code == 404


def test_evidence_requires_authentication(sample_finding):
    response = client.get(
        f"/api/v1/findings/{sample_finding['id']}/evidence"
    )

    assert response.status_code in (401, 403)


def test_get_nonexistent_evidence(authenticated_user):
    response = client.get(
        "/api/v1/evidence/999999",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 404