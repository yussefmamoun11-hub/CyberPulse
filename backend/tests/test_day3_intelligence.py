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
from app.models.vulnerabilities_and_findings import (
    Evidence,
    Finding,
    Vulnerability,
)
from app.services.nlp_day3_client import get_nlp_day3_client

client = TestClient(app)


class FakeDay3Client:
    def __init__(self):
        self.responses = {}
        self.calls = []

    def post(self, path, payload):
        self.calls.append((path, payload))
        response = self.responses.get(path)

        if isinstance(response, Exception):
            raise response

        if response is None:
            raise AssertionError(f"Unexpected NLP path: {path}")

        return response


@pytest.fixture
def day3_environment():
    email = f"day3-{uuid.uuid4().hex}@example.com"
    password = "Day3TestPassword123"

    registered = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "full_name": "Day 3 Test User",
            "password": password,
        },
    )
    assert registered.status_code == 201, registered.text

    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200, login.text

    headers = {
        "Authorization": f"Bearer {login.json()['access_token']}"
    }

    db = SessionLocal()
    asset = None
    vulnerability = None
    technology_created = False
    technology_id = None
    user_id = None

    try:
        user = db.query(User).filter(User.email == email).one()
        user_id = user.id

        asset = Asset(
            name="Day 3 test server",
            asset_type="server",
            environment="test",
            criticality="medium",
            owner_id=user.id,
        )
        technology = db.query(Technology).filter(
            Technology.name == "Apache HTTP Server"
        ).first()

        if technology is None:
            technology = Technology(
                name="Apache HTTP Server",
                vendor="Apache",
                category="web_server",
            )
            db.add(technology)
            db.flush()
            technology_created = True

        technology_id = technology.id

        vulnerability = Vulnerability(
            cve_id=f"CVE-2099-{uuid.uuid4().int % 90000 + 10000}",
            title="Day 3 test vulnerability",
            description="Test vulnerability description",
            severity="high",
        )

        db.add_all([asset, technology, vulnerability])
        db.flush()

        software = SoftwareVersion(
            asset_id=asset.id,
            technology_id=technology.id,
            version="2.4.50",
        )
        db.add(software)
        db.flush()

        finding = Finding(
            asset_id=asset.id,
            vulnerability_id=vulnerability.id,
            software_version_id=software.id,
            status="open",
            applicability_status="unknown",
        )
        db.add(finding)
        db.commit()

        yield {
            "headers": headers,
            "finding_id": finding.id,
            "asset_id": asset.id,
            "cve_id": vulnerability.cve_id,
            "user_id": user.id,
        }

    finally:
        if asset is not None:
            db.query(Evidence).filter(
                Evidence.finding_id.in_(
                    db.query(Finding.id).filter(
                        Finding.asset_id == asset.id
                    )
                )
            ).delete(synchronize_session=False)

            db.query(Finding).filter(
                Finding.asset_id == asset.id
            ).delete(synchronize_session=False)

            db.query(SoftwareVersion).filter(
                SoftwareVersion.asset_id == asset.id
            ).delete(synchronize_session=False)

            db.query(Asset).filter(
                Asset.id == asset.id
            ).delete(synchronize_session=False)

        if vulnerability is not None:
            if vulnerability is not None:
                db.delete(vulnerability)

            if technology_created and technology_id is not None:
                db.query(Technology).filter(
                    Technology.id == technology_id
                ).delete(synchronize_session=False)

        if user_id is not None:
            db.query(User).filter(User.id == user_id).delete(
                synchronize_session=False
            )

        db.commit()
        db.close()


@pytest.fixture
def second_user_headers():
    email = f"day3-other-{uuid.uuid4().hex}@example.com"
    password = "Day3TestPassword123"

    registered = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "full_name": "Another Day 3 User",
            "password": password,
        },
    )
    assert registered.status_code == 201, registered.text

    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200, login.text

    headers = {
        "Authorization": f"Bearer {login.json()['access_token']}"
    }

    yield headers

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        if user is not None:
            db.delete(user)
            db.commit()
    finally:
        db.close()


@pytest.fixture
def fake_day3_client():
    fake = FakeDay3Client()
    app.dependency_overrides[get_nlp_day3_client] = lambda: fake

    yield fake

    app.dependency_overrides.pop(get_nlp_day3_client, None)


def test_assessment_persists_applicability_and_evidence(
    day3_environment,
    fake_day3_client,
):
    fake_day3_client.responses[
        "/api/v1/intelligence/assess"
    ] = {
        "asset_id": str(day3_environment["asset_id"]),
        "finding_id": str(day3_environment["finding_id"]),
        "lookup": {
            "retrieved_at": "2026-12-17T00:00:00Z",
            "records": [],
            "sources_checked": [],
            "provider_errors": [],
        },
        "matches": [
            {
                "vulnerability_id": day3_environment["cve_id"],
                "component": {
                    "product_name": "Apache HTTP Server",
                    "vendor": "Apache",
                    "version": "2.4.50",
                },
                "status": "affected",
                "confidence": 0.98,
                "evidence": [],
                "source_references": [],
                "explanation": "Test assessment",
            }
        ],
        "assessment_note": "Test assessment completed",
    }

    response = client.post(
        f"/api/v1/day3/findings/{day3_environment['finding_id']}/assess",
        headers=day3_environment["headers"],
    )

    assert response.status_code == 200, response.text
    assert response.json()["applicability_status"] == "affected"
    assert response.json()["confidence_score"] == 0.98

    db = SessionLocal()
    try:
        finding = db.query(Finding).filter(
            Finding.id == day3_environment["finding_id"]
        ).one()

        evidence = db.query(Evidence).filter(
            Evidence.finding_id == finding.id,
            Evidence.evidence_type == "nlp_applicability_assessment",
        ).one()

        assert finding.applicability_status == "affected"
        assert evidence.structured_data["assessment"]["status"] == "affected"
    finally:
        db.close()


def test_assessment_rejects_another_users_finding(
    day3_environment,
    second_user_headers,
    fake_day3_client,
):
    response = client.post(
        f"/api/v1/day3/findings/{day3_environment['finding_id']}/assess",
        headers=second_user_headers,
    )

    assert response.status_code == 404
    assert fake_day3_client.calls == []


def test_remediation_requires_affected_status(
    day3_environment,
    fake_day3_client,
):
    response = client.post(
        f"/api/v1/day3/findings/{day3_environment['finding_id']}/remediation",
        headers=day3_environment["headers"],
    )

    assert response.status_code == 409
    assert fake_day3_client.calls == []


def test_verification_never_trusts_user_report_as_technical_proof(
    day3_environment,
    fake_day3_client,
):
    fake_day3_client.responses[
        "/api/v1/verification/assess"
    ] = {
        "status": "UNABLE_TO_VERIFY",
        "asset_id": str(day3_environment["asset_id"]),
        "finding_id": str(day3_environment["finding_id"]),
        "verified": False,
        "explanation": "No independent technical check supplied",
        "evidence_reference": None,
    }

    response = client.post(
        f"/api/v1/day3/findings/{day3_environment['finding_id']}/verification-assessment",
        headers=day3_environment["headers"],
        json={
            "remediation_reported_by_user": True,
            "observed_version": "2.4.51",
            "expected_fixed_version": "2.4.51",
        },
    )

    assert response.status_code == 200, response.text
    assert response.json()["verified"] is False
    assert response.json()["verification_persisted"] is False
    assert response.json()["finding_closed"] is False

    path, payload = fake_day3_client.calls[0]
    assert path == "/api/v1/verification/assess"
    assert payload["technical_check_passed"] is False
