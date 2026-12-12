
import uuid

import pytest
from fastapi.testclient import TestClient

from app.database.session import SessionLocal
from app.main import app
from app.models.identity_and_assets import Asset, SoftwareVersion, User
from app.models.vulnerabilities_and_findings import (
    Finding,
    ProviderAdvisory,
    ThreatIntelligenceSource,
    Vulnerability,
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
                "full_name": "Vulnerability Test User",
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
                item[0]
                for item in db.query(Asset.id).filter(
                    Asset.owner_id.in_(user_ids)
                ).all()
            ]

            if asset_ids:
                db.query(Finding).filter(
                    Finding.asset_id.in_(asset_ids)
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
            "name": f"Vulnerability Test Server {uuid.uuid4().hex}",
            "asset_type": "server",
            "environment": "staging",
            "criticality": "high",
        },
    )
    assert response.status_code == 201
    return response.json()


@pytest.fixture
def vulnerability_factory(authenticated_user):
    created_ids = []

    def create_vulnerability(**overrides):
        payload = {
            "cve_id": f"CVE-2026-{uuid.uuid4().hex[:8]}",
            "title": "Test Vulnerability",
            "description": "A vulnerability created for automated testing.",
            "severity": "high",
            "cvss_score": 8.5,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "affected_cpes": ["cpe:/a:test:product"],
            "references": ["https://example.com/reference"],
        }
        payload.update(overrides)

        response = client.post(
            "/api/v1/vulnerabilities",
            headers=authenticated_user["headers"],
            json=payload,
        )
        assert response.status_code == 201, response.text

        created_ids.append(response.json()["id"])
        return response.json()

    yield create_vulnerability

    db = SessionLocal()
    try:
        if created_ids:
            db.query(Finding).filter(
                Finding.vulnerability_id.in_(created_ids)
            ).delete(synchronize_session=False)

            db.query(Vulnerability).filter(
                Vulnerability.id.in_(created_ids)
            ).delete(synchronize_session=False)

        db.commit()
    finally:
        db.close()


@pytest.fixture
def sample_vulnerability(vulnerability_factory):
    return vulnerability_factory()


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


# ==================== VULNERABILITY TESTS ====================

def test_create_vulnerability(
    authenticated_user,
    vulnerability_factory,
):
    vulnerability = vulnerability_factory()

    assert vulnerability["cve_id"].startswith("CVE-2026-")
    assert vulnerability["title"] == "Test Vulnerability"
    assert vulnerability["severity"] == "high"
    assert vulnerability["cvss_score"] == 8.5


def test_create_vulnerability_normalizes_severity(
    authenticated_user,
):
    response = client.post(
        "/api/v1/vulnerabilities",
        headers=authenticated_user["headers"],
        json={
            "cve_id": f"CVE-2026-{uuid.uuid4().hex[:8]}",
            "title": "Severity Test",
            "description": "Testing severity normalization.",
            "severity": "CRITICAL",
        },
    )

    assert response.status_code == 201
    assert response.json()["severity"] == "critical"

    db = SessionLocal()
    try:
        db.query(Vulnerability).filter(
            Vulnerability.id == response.json()["id"]
        ).delete()
        db.commit()
    finally:
        db.close()


def test_create_duplicate_vulnerability(
    authenticated_user,
    sample_vulnerability,
):
    response = client.post(
        "/api/v1/vulnerabilities",
        headers=authenticated_user["headers"],
        json={
            "cve_id": sample_vulnerability["cve_id"],
            "title": "Duplicate Vulnerability",
            "description": "Duplicate CVE test.",
            "severity": "high",
        },
    )

    assert response.status_code == 409


def test_create_vulnerability_with_invalid_severity(
    authenticated_user,
):
    response = client.post(
        "/api/v1/vulnerabilities",
        headers=authenticated_user["headers"],
        json={
            "cve_id": f"CVE-2026-{uuid.uuid4().hex[:8]}",
            "title": "Invalid Severity",
            "description": "Testing invalid severity.",
            "severity": "extreme",
        },
    )

    assert response.status_code == 422


def test_create_vulnerability_with_invalid_source(
    authenticated_user,
):
    response = client.post(
        "/api/v1/vulnerabilities",
        headers=authenticated_user["headers"],
        json={
            "cve_id": f"CVE-2026-{uuid.uuid4().hex[:8]}",
            "title": "Invalid Source",
            "description": "Testing invalid source.",
            "severity": "high",
            "source_id": 999999,
        },
    )

    assert response.status_code == 404


def test_get_vulnerabilities(
    authenticated_user,
    sample_vulnerability,
):
    response = client.get(
        "/api/v1/vulnerabilities",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert any(
        item["id"] == sample_vulnerability["id"]
        for item in response.json()
    )


def test_filter_vulnerabilities_by_cve(
    authenticated_user,
    sample_vulnerability,
):
    response = client.get(
        "/api/v1/vulnerabilities",
        headers=authenticated_user["headers"],
        params={"cve_id": sample_vulnerability["cve_id"]},
    )

    assert response.status_code == 200
    assert all(
        sample_vulnerability["cve_id"] in item["cve_id"]
        for item in response.json()
    )


def test_filter_vulnerabilities_by_severity(
    authenticated_user,
    sample_vulnerability,
):
    response = client.get(
        "/api/v1/vulnerabilities",
        headers=authenticated_user["headers"],
        params={"severity": "HIGH"},
    )

    assert response.status_code == 200
    assert all(
        item["severity"] == "high"
        for item in response.json()
    )


def test_filter_vulnerabilities_invalid_severity(
    authenticated_user,
):
    response = client.get(
        "/api/v1/vulnerabilities",
        headers=authenticated_user["headers"],
        params={"severity": "extreme"},
    )

    assert response.status_code == 422


def test_get_vulnerability_by_id(
    authenticated_user,
    sample_vulnerability,
):
    response = client.get(
        f"/api/v1/vulnerabilities/{sample_vulnerability['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert response.json()["id"] == sample_vulnerability["id"]


def test_get_vulnerability_by_cve_returns_provider_advisories(
    authenticated_user,
    sample_vulnerability,
):
    db = SessionLocal()
    source_id = None
    advisory_id = None

    try:
        source = ThreatIntelligenceSource(
            name=f"Test Provider {uuid.uuid4().hex}",
            source_type="test",
            base_url="https://example.com/advisories",
        )
        db.add(source)
        db.flush()
        source_id = source.id

        advisory = ProviderAdvisory(
            source_id=source.id,
            native_id=f"TEST-{uuid.uuid4().hex[:12]}",
            cve_id=sample_vulnerability["cve_id"],
            vulnerability_id=sample_vulnerability["id"],
            title="Provider advisory for test CVE",
            summary="Source-specific advisory details.",
            severity="high",
            references=["https://example.com/advisory"],
            aliases=[sample_vulnerability["cve_id"]],
        )
        db.add(advisory)
        db.commit()
        advisory_id = advisory.id

        response = client.get(
            f"/api/v1/vulnerabilities/by-cve/{sample_vulnerability['cve_id'].lower()}",
            headers=authenticated_user["headers"],
        )

        assert response.status_code == 200
        payload = response.json()
        assert payload["cve_id"] == sample_vulnerability["cve_id"]
        assert len(payload["advisories"]) == 1
        assert payload["advisories"][0]["native_id"] == advisory.native_id
        assert payload["advisories"][0]["references"] == [
            "https://example.com/advisory"
        ]
        assert payload["advisories"][0]["source"]["name"] == source.name

    finally:
        if advisory_id is not None:
            db.query(ProviderAdvisory).filter(
                ProviderAdvisory.id == advisory_id
            ).delete(synchronize_session=False)
        if source_id is not None:
            db.query(ThreatIntelligenceSource).filter(
                ThreatIntelligenceSource.id == source_id
            ).delete(synchronize_session=False)
        db.commit()
        db.close()


def test_get_vulnerability_by_unknown_cve_returns_404(authenticated_user):
    response = client.get(
        "/api/v1/vulnerabilities/by-cve/CVE-2099-99999",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 404


def test_get_nonexistent_vulnerability(authenticated_user):
    response = client.get(
        "/api/v1/vulnerabilities/999999",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 404


def test_update_vulnerability(
    authenticated_user,
    sample_vulnerability,
):
    payload = {
        "cve_id": sample_vulnerability["cve_id"],
        "title": "Updated Vulnerability",
        "description": "Updated description.",
        "severity": "critical",
        "cvss_score": 9.8,
    }

    response = client.put(
        f"/api/v1/vulnerabilities/{sample_vulnerability['id']}",
        headers=authenticated_user["headers"],
        json=payload,
    )

    assert response.status_code == 200
    assert response.json()["title"] == "Updated Vulnerability"
    assert response.json()["severity"] == "critical"
    assert response.json()["cvss_score"] == 9.8


def test_delete_vulnerability(
    authenticated_user,
    vulnerability_factory,
):
    vulnerability = vulnerability_factory()

    response = client.delete(
        f"/api/v1/vulnerabilities/{vulnerability['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 204

    check = client.get(
        f"/api/v1/vulnerabilities/{vulnerability['id']}",
        headers=authenticated_user["headers"],
    )
    assert check.status_code == 404


def test_cannot_delete_vulnerability_with_findings(
    authenticated_user,
    sample_vulnerability,
    sample_finding,
):
    response = client.delete(
        f"/api/v1/vulnerabilities/{sample_vulnerability['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 409


def test_vulnerabilities_require_authentication():
    response = client.get("/api/v1/vulnerabilities")
    assert response.status_code in (401, 403)


# ==================== FINDING TESTS ====================

def test_create_finding(sample_finding, sample_asset, sample_vulnerability):
    assert sample_finding["asset_id"] == sample_asset["id"]
    assert sample_finding["vulnerability_id"] == sample_vulnerability["id"]
    assert sample_finding["status"] == "open"
    assert sample_finding["confidence_score"] == 0.95


def test_create_finding_with_invalid_status(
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
            "status": "invalid",
        },
    )

    assert response.status_code == 422


def test_create_finding_with_invalid_asset(
    authenticated_user,
    sample_vulnerability,
):
    response = client.post(
        "/api/v1/findings",
        headers=authenticated_user["headers"],
        json={
            "asset_id": 999999,
            "vulnerability_id": sample_vulnerability["id"],
        },
    )

    assert response.status_code == 404


def test_create_finding_with_invalid_vulnerability(
    authenticated_user,
    sample_asset,
):
    response = client.post(
        "/api/v1/findings",
        headers=authenticated_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "vulnerability_id": 999999,
        },
    )

    assert response.status_code == 404


def test_user_cannot_create_finding_for_another_users_asset(
    second_user,
    sample_asset,
    sample_vulnerability,
):
    response = client.post(
        "/api/v1/findings",
        headers=second_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "vulnerability_id": sample_vulnerability["id"],
        },
    )

    assert response.status_code == 404


def test_get_findings(
    authenticated_user,
    sample_finding,
):
    response = client.get(
        "/api/v1/findings",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert any(
        item["id"] == sample_finding["id"]
        for item in response.json()
    )


def test_filter_findings_by_asset(
    authenticated_user,
    sample_asset,
    sample_finding,
):
    response = client.get(
        "/api/v1/findings",
        headers=authenticated_user["headers"],
        params={"asset_id": sample_asset["id"]},
    )

    assert response.status_code == 200
    assert all(
        item["asset_id"] == sample_asset["id"]
        for item in response.json()
    )


def test_filter_findings_by_status(
    authenticated_user,
    sample_finding,
):
    response = client.get(
        "/api/v1/findings",
        headers=authenticated_user["headers"],
        params={"status": "open"},
    )

    assert response.status_code == 200
    assert all(
        item["status"] == "open"
        for item in response.json()
    )


def test_filter_findings_by_severity(
    authenticated_user,
    sample_finding,
):
    response = client.get(
        "/api/v1/findings",
        headers=authenticated_user["headers"],
        params={"severity": "high"},
    )

    assert response.status_code == 200
    assert any(
        item["id"] == sample_finding["id"]
        for item in response.json()
    )


def test_get_findings_for_asset_route(
    authenticated_user,
    sample_asset,
    sample_finding,
):
    response = client.get(
        f"/api/v1/assets/{sample_asset['id']}/findings",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert any(
        item["id"] == sample_finding["id"]
        for item in response.json()
    )


def test_user_cannot_list_another_users_asset_findings(
    second_user,
    sample_asset,
):
    response = client.get(
        f"/api/v1/assets/{sample_asset['id']}/findings",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


def test_get_finding_by_id(
    authenticated_user,
    sample_finding,
):
    response = client.get(
        f"/api/v1/findings/{sample_finding['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert response.json()["id"] == sample_finding["id"]


def test_user_cannot_access_another_users_finding(
    second_user,
    sample_finding,
):
    response = client.get(
        f"/api/v1/findings/{sample_finding['id']}",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


def test_update_finding(
    authenticated_user,
    sample_finding,
    sample_asset,
    sample_vulnerability,
):
    response = client.put(
        f"/api/v1/findings/{sample_finding['id']}",
        headers=authenticated_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "vulnerability_id": sample_vulnerability["id"],
            "status": "confirmed",
            "confidence_score": 0.99,
            "applicability_reason": "Confirmed by testing.",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "confirmed"
    assert response.json()["confidence_score"] == 0.99


def test_patch_finding_updates_only_supplied_fields(
    authenticated_user,
    sample_finding,
):
    response = client.patch(
        f"/api/v1/findings/{sample_finding['id']}",
        headers=authenticated_user["headers"],
        json={
            "applicability_status": "needs_review",
            "confidence_score": 0.65,
        },
    )

    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["applicability_status"] == "needs_review"
    assert payload["confidence_score"] == 0.65
    assert payload["status"] == "open"
    assert payload["asset_id"] == sample_finding["asset_id"]


def test_patch_finding_rejects_invalid_workflow_status(
    authenticated_user,
    sample_finding,
):
    response = client.patch(
        f"/api/v1/findings/{sample_finding['id']}",
        headers=authenticated_user["headers"],
        json={"status": "unknown"},
    )

    assert response.status_code == 422


def test_user_cannot_patch_another_users_finding(
    second_user,
    sample_finding,
):
    response = client.patch(
        f"/api/v1/findings/{sample_finding['id']}",
        headers=second_user["headers"],
        json={"status": "confirmed"},
    )

    assert response.status_code == 404


def test_delete_finding(
    authenticated_user,
    sample_finding,
):
    response = client.delete(
        f"/api/v1/findings/{sample_finding['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 204

    check = client.get(
        f"/api/v1/findings/{sample_finding['id']}",
        headers=authenticated_user["headers"],
    )
    assert check.status_code == 404


def test_findings_require_authentication():
    response = client.get("/api/v1/findings")
    assert response.status_code in (401, 403)
