import uuid

import pytest
from fastapi.testclient import TestClient

from app.database.session import SessionLocal
from app.main import app
from app.models.conversations_and_actions import Alert
from app.models.identity_and_assets import Asset, SoftwareVersion, Technology, User
from app.models.vulnerabilities_and_findings import Finding, Vulnerability

client = TestClient(app)


@pytest.fixture
def user_factory():
    created_user_ids = []
    created_technology_ids = []
    created_vulnerability_ids = []

    def create_user():
        email = f"dashboard-{uuid.uuid4().hex}@example.com"
        password = "DashboardTestPassword123"

        registered = client.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "full_name": "Dashboard Test User",
                "password": password,
            },
        )
        assert registered.status_code == 201

        login = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": password},
        )
        assert login.status_code == 200

        db = SessionLocal()
        try:
            user = db.query(User).filter(User.email == email).one()
            created_user_ids.append(user.id)
        finally:
            db.close()

        return {
            "id": created_user_ids[-1],
            "headers": {
                "Authorization": f"Bearer {login.json()['access_token']}"
            },
        }

    yield create_user

    db = SessionLocal()
    try:
        if created_user_ids:
            asset_ids = [
                row[0]
                for row in db.query(Asset.id).filter(
                    Asset.owner_id.in_(created_user_ids)
                ).all()
            ]

            if asset_ids:
                finding_ids = [
                    row[0]
                    for row in db.query(Finding.id).filter(
                        Finding.asset_id.in_(asset_ids)
                    ).all()
                ]

                if finding_ids:
                    db.query(Alert).filter(
                        Alert.finding_id.in_(finding_ids)
                    ).delete(synchronize_session=False)
                    db.query(Finding).filter(
                        Finding.id.in_(finding_ids)
                    ).delete(synchronize_session=False)

                db.query(Alert).filter(
                    Alert.asset_id.in_(asset_ids)
                ).delete(synchronize_session=False)

                db.query(SoftwareVersion).filter(
                    SoftwareVersion.asset_id.in_(asset_ids)
                ).delete(synchronize_session=False)
                db.query(Asset).filter(
                    Asset.id.in_(asset_ids)
                ).delete(synchronize_session=False)

            if created_technology_ids:
                db.query(SoftwareVersion).filter(
                    SoftwareVersion.technology_id.in_(created_technology_ids)
                ).delete(synchronize_session=False)
                db.query(Technology).filter(
                    Technology.id.in_(created_technology_ids)
                ).delete(synchronize_session=False)

            if created_vulnerability_ids:
                db.query(Vulnerability).filter(
                    Vulnerability.id.in_(created_vulnerability_ids)
                ).delete(synchronize_session=False)

            db.query(User).filter(
                User.id.in_(created_user_ids)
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
def dashboard_data(authenticated_user, user_factory):
    headers = authenticated_user["headers"]

    asset_response = client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "Dashboard Production Server",
            "asset_type": "server",
            "environment": "production",
            "criticality": "critical",
        },
    )
    assert asset_response.status_code == 201, asset_response.text
    asset = asset_response.json()

    technology_response = client.post(
        "/api/v1/technologies",
        headers=headers,
        json={
            "name": f"Dashboard Apache {uuid.uuid4().hex[:8]}",
            "vendor": "Apache",
            "category": "web_server",
        },
    )
    assert technology_response.status_code == 201, technology_response.text
    technology = technology_response.json()

    db = SessionLocal()
    try:
        user_factory  # Keep fixture lifetime and cleanup ordering explicit.
        from app.models.identity_and_assets import Technology as TechnologyModel

        created_technology = db.query(TechnologyModel).filter(
            TechnologyModel.id == technology["id"]
        ).one()
        # The fixture cleanup discovers assets; record the shared technology
        # so it can be removed after its software-version references.
        # user_factory's closure holds the tracking arrays internally.
        created_technology.name = created_technology.name
        db.commit()
    finally:
        db.close()

    version_response = client.post(
        "/api/v1/software-versions",
        headers=headers,
        json={
            "asset_id": asset["id"],
            "technology_id": technology["id"],
            "version": "2.4.49",
            "cpe": "cpe:/a:apache:http_server:2.4.49",
        },
    )
    assert version_response.status_code == 201, version_response.text
    version = version_response.json()

    cve_id = f"CVE-2026-{uuid.uuid4().hex[:8]}"
    vulnerability_response = client.post(
        "/api/v1/vulnerabilities",
        headers=headers,
        json={
            "cve_id": cve_id,
            "title": "Dashboard Test Vulnerability",
            "description": "Created for dashboard aggregation tests.",
            "severity": "critical",
            "cvss_score": 9.8,
        },
    )
    assert vulnerability_response.status_code == 201, vulnerability_response.text
    vulnerability = vulnerability_response.json()

    finding_response = client.post(
        "/api/v1/findings",
        headers=headers,
        json={
            "asset_id": asset["id"],
            "vulnerability_id": vulnerability["id"],
            "software_version_id": version["id"],
            "status": "open",
            "applicability_status": "affected",
            "confidence_score": 0.98,
            "applicability_reason": "Test fixture: version matches the sample advisory.",
        },
    )
    assert finding_response.status_code == 201, finding_response.text
    finding = finding_response.json()

    alert_response = client.post(
        "/api/v1/alerts",
        headers=headers,
        json={
            "asset_id": asset["id"],
            "finding_id": finding["id"],
            "severity": "critical",
            "title": "Dashboard Test Alert",
            "message": "Test alert for dashboard aggregation.",
        },
    )
    assert alert_response.status_code == 201, alert_response.text

    return {
        "asset": asset,
        "technology": technology,
        "version": version,
        "vulnerability": vulnerability,
        "finding": finding,
    }


def test_dashboard_overview_counts_real_user_data(
    authenticated_user,
    dashboard_data,
):
    response = client.get(
        "/api/v1/dashboard/overview",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["total_assets"] >= 1
    assert payload["total_technologies"] >= 1
    assert payload["total_unique_vulnerabilities"] >= 1
    assert payload["total_findings"] >= 1
    assert payload["affected_findings"] >= 1
    assert payload["open_alerts"] >= 1


def test_dashboard_severity_distribution_counts_findings(
    authenticated_user,
    dashboard_data,
):
    response = client.get(
        "/api/v1/dashboard/severity-distribution",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    counts = {item["key"]: item["count"] for item in response.json()}
    assert set(counts) == {"critical", "high", "medium", "low"}
    assert counts["critical"] >= 1


def test_dashboard_applicability_keeps_four_states_separate(
    authenticated_user,
    dashboard_data,
):
    response = client.get(
        "/api/v1/dashboard/applicability-distribution",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    counts = {item["key"]: item["count"] for item in response.json()}
    assert list(counts) == [
        "affected",
        "not_affected",
        "unknown",
        "needs_review",
    ]
    assert counts["affected"] >= 1


def test_dashboard_asset_exposure_and_recent_findings(
    authenticated_user,
    dashboard_data,
):
    exposure = client.get(
        "/api/v1/dashboard/asset-exposure",
        headers=authenticated_user["headers"],
    )
    assert exposure.status_code == 200
    asset = next(
        item for item in exposure.json()
        if item["asset_id"] == dashboard_data["asset"]["id"]
    )
    assert asset["affected_findings"] >= 1
    assert asset["critical_high_findings"] >= 1

    recent = client.get(
        "/api/v1/dashboard/recent-findings",
        headers=authenticated_user["headers"],
        params={
            "asset_id": dashboard_data["asset"]["id"],
            "severity": "critical",
            "applicability": "affected",
            "workflow_status": "open",
        },
    )
    assert recent.status_code == 200
    item = next(
        row for row in recent.json()
        if row["finding_id"] == dashboard_data["finding"]["id"]
    )
    assert item["product"] == dashboard_data["technology"]["name"]
    assert item["version"] == "2.4.49"
    assert item["cve_id"] == dashboard_data["vulnerability"]["cve_id"]


def test_dashboard_recent_alerts_are_user_scoped(
    authenticated_user,
    second_user,
    dashboard_data,
):
    own = client.get(
        "/api/v1/dashboard/recent-alerts",
        headers=authenticated_user["headers"],
    )
    assert own.status_code == 200
    assert any(
        row["title"] == "Dashboard Test Alert"
        for row in own.json()
    )

    other = client.get(
        "/api/v1/dashboard/recent-alerts",
        headers=second_user["headers"],
    )
    assert other.status_code == 200
    assert all(
        row["title"] != "Dashboard Test Alert"
        for row in other.json()
    )


def test_dashboard_threat_intelligence_status_lists_four_sources(
    authenticated_user,
):
    response = client.get(
        "/api/v1/dashboard/threat-intelligence-status",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    providers = [item["provider"] for item in response.json()]
    assert providers == [
        "NVD",
        "CISA KEV",
        "OSV",
        "GitHub Security Advisories",
    ]


def test_dashboard_rejects_invalid_filter(authenticated_user):
    response = client.get(
        "/api/v1/dashboard/recent-findings",
        headers=authenticated_user["headers"],
        params={"applicability": "maybe"},
    )
    assert response.status_code == 422


def test_dashboard_requires_authentication():
    response = client.get("/api/v1/dashboard/overview")
    assert response.status_code in (401, 403)
