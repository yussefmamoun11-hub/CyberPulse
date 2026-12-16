import uuid

import pytest
from fastapi.testclient import TestClient

from app.database.session import SessionLocal
from app.main import app
from app.models.conversations_and_actions import RemediationRecord, VerificationRecord
from app.models.identity_and_assets import Asset, SoftwareVersion, User
from app.models.vulnerabilities_and_findings import Finding, Vulnerability

client = TestClient(app)


@pytest.fixture
def user_factory():
    created_emails = []

    def create_user():
        email = f"remediation-{uuid.uuid4().hex}@example.com"
        password = "TestPassword123"

        register = client.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "full_name": "Remediation Test User",
                "password": password,
            },
        )
        assert register.status_code == 201, register.text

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
                    db.query(VerificationRecord).filter(
                        VerificationRecord.finding_id.in_(finding_ids)
                    ).delete(synchronize_session=False)

                    db.query(RemediationRecord).filter(
                        RemediationRecord.finding_id.in_(finding_ids)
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

            db.query(Vulnerability).filter(
                Vulnerability.cve_id.like("CVE-2026-REMTEST-%")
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
            "name": f"Remediation Test Server {uuid.uuid4().hex}",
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
            "cve_id": f"CVE-2026-REMTEST-{uuid.uuid4().hex[:8]}",
            "title": "Remediation Test Vulnerability",
            "description": "A vulnerability for remediation testing.",
            "severity": "high",
            "cvss_score": 8.5,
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
def sample_remediation(authenticated_user, sample_finding):
    response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/remediations",
        headers=authenticated_user["headers"],
        json={
            "action_type": "patch",
            "action_source": "recommended",
            "summary": "Apply security patch",
            "steps_taken": "Patch is scheduled.",
            "status": "planned",
        },
    )

    assert response.status_code == 201, response.text
    return response.json()


# ==================== REMEDIATION TESTS ====================


def test_create_recommended_remediation(
    authenticated_user,
    sample_finding,
):
    response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/remediations",
        headers=authenticated_user["headers"],
        json={
            "action_type": "patch",
            "action_source": "recommended",
            "summary": "Upgrade vulnerable package",
            "steps_taken": "Waiting for maintenance window.",
        },
    )

    assert response.status_code == 201, response.text

    data = response.json()

    assert data["finding_id"] == sample_finding["id"]
    assert data["action_type"] == "patch"
    assert data["action_source"] == "recommended"
    assert data["summary"] == "Upgrade vulnerable package"
    assert data["status"] == "planned"
    assert data["created_at"] is not None
    assert data["completed_at"] is None


def test_create_user_reported_remediation(
    authenticated_user,
    sample_finding,
):
    response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/remediations",
        headers=authenticated_user["headers"],
        json={
            "action_type": "config_change",
            "action_source": "user_reported",
            "summary": "Firewall rule updated",
            "steps_taken": "Blocked suspicious inbound traffic.",
            "performed_by": "Security Team",
        },
    )

    assert response.status_code == 201, response.text

    data = response.json()

    assert data["action_source"] == "user_reported"
    assert data["performed_by"] == "Security Team"
    assert data["steps_taken"] == "Blocked suspicious inbound traffic."


def test_create_completed_remediation_sets_timestamp(
    authenticated_user,
    sample_finding,
):
    response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/remediations",
        headers=authenticated_user["headers"],
        json={
            "action_type": "upgrade",
            "summary": "Upgrade completed",
            "status": "completed",
        },
    )

    assert response.status_code == 201, response.text
    assert response.json()["completed_at"] is not None


def test_get_remediation(
    authenticated_user,
    sample_remediation,
):
    response = client.get(
        f"/api/v1/remediations/{sample_remediation['id']}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert response.json()["id"] == sample_remediation["id"]
    assert response.json()["summary"] == "Apply security patch"


def test_list_finding_remediations(
    authenticated_user,
    sample_finding,
    sample_remediation,
):
    response = client.get(
        f"/api/v1/findings/{sample_finding['id']}/remediations",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["id"] == sample_remediation["id"]


def test_update_remediation_fields(
    authenticated_user,
    sample_remediation,
):
    response = client.patch(
        f"/api/v1/remediations/{sample_remediation['id']}",
        headers=authenticated_user["headers"],
        json={
            "summary": "Patch successfully installed",
            "steps_taken": "Updated package and restarted service.",
            "performed_by": "Platform Team",
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["summary"] == "Patch successfully installed"
    assert data["steps_taken"] == "Updated package and restarted service."
    assert data["performed_by"] == "Platform Team"
    assert data["action_source"] == "recommended"


def test_update_remediation_status_sets_completed_at(
    authenticated_user,
    sample_remediation,
):
    response = client.patch(
        f"/api/v1/remediations/{sample_remediation['id']}",
        headers=authenticated_user["headers"],
        json={"status": "completed"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "completed"
    assert response.json()["completed_at"] is not None


def test_created_at_is_preserved_after_update(
    authenticated_user,
    sample_remediation,
):
    original_created_at = sample_remediation["created_at"]

    response = client.patch(
        f"/api/v1/remediations/{sample_remediation['id']}",
        headers=authenticated_user["headers"],
        json={"summary": "Updated summary"},
    )

    assert response.status_code == 200
    assert response.json()["created_at"] == original_created_at


def test_completed_at_is_preserved_after_status_changes(
    authenticated_user,
    sample_remediation,
):
    url = f"/api/v1/remediations/{sample_remediation['id']}"
    headers = authenticated_user["headers"]

    completed = client.patch(
        url,
        headers=headers,
        json={"status": "completed"},
    )

    assert completed.status_code == 200
    original_completed_at = completed.json()["completed_at"]

    reopened = client.patch(
        url,
        headers=headers,
        json={"status": "in_progress"},
    )

    assert reopened.status_code == 200
    assert reopened.json()["completed_at"] == original_completed_at

    completed_again = client.patch(
        url,
        headers=headers,
        json={"status": "completed"},
    )

    assert completed_again.status_code == 200
    assert completed_again.json()["completed_at"] == original_completed_at


def test_create_remediation_for_invalid_finding(authenticated_user):
    response = client.post(
        "/api/v1/findings/999999999/remediations",
        headers=authenticated_user["headers"],
        json={
            "action_type": "patch",
            "summary": "Invalid finding remediation",
        },
    )

    assert response.status_code == 404


def test_reject_invalid_remediation_status(
    authenticated_user,
    sample_finding,
):
    response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/remediations",
        headers=authenticated_user["headers"],
        json={
            "action_type": "patch",
            "summary": "Invalid status",
            "status": "unknown",
        },
    )

    assert response.status_code == 422


def test_reject_invalid_action_source(
    authenticated_user,
    sample_finding,
):
    response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/remediations",
        headers=authenticated_user["headers"],
        json={
            "action_type": "patch",
            "summary": "Invalid source",
            "action_source": "system_generated",
        },
    )

    assert response.status_code == 422


def test_reject_empty_update(
    authenticated_user,
    sample_remediation,
):
    response = client.patch(
        f"/api/v1/remediations/{sample_remediation['id']}",
        headers=authenticated_user["headers"],
        json={},
    )

    assert response.status_code == 422


def test_user_cannot_create_remediation_for_another_users_finding(
    second_user,
    sample_finding,
):
    response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/remediations",
        headers=second_user["headers"],
        json={
            "action_type": "patch",
            "summary": "Unauthorized remediation",
        },
    )

    assert response.status_code == 404


def test_user_cannot_list_another_users_remediations(
    second_user,
    sample_finding,
):
    response = client.get(
        f"/api/v1/findings/{sample_finding['id']}/remediations",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


def test_user_cannot_retrieve_another_users_remediation(
    second_user,
    sample_remediation,
):
    response = client.get(
        f"/api/v1/remediations/{sample_remediation['id']}",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


def test_user_cannot_update_another_users_remediation(
    second_user,
    sample_remediation,
):
    response = client.patch(
        f"/api/v1/remediations/{sample_remediation['id']}",
        headers=second_user["headers"],
        json={"status": "completed"},
    )

    assert response.status_code == 404


def test_remediation_requires_authentication(sample_finding):
    response = client.get(
        f"/api/v1/findings/{sample_finding['id']}/remediations"
    )

    assert response.status_code == 401


# ==================== VERIFICATION TESTS ====================


def test_create_and_list_verifications(
    authenticated_user,
    sample_finding,
    sample_remediation,
):
    create_response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/verifications",
        headers=authenticated_user["headers"],
        json={
            "remediation_id": sample_remediation["id"],
            "verification_method": "manual_review",
            "is_resolved": True,
            "notes": "Patch was applied and the issue is resolved.",
            "verified_by": "Security Team",
        },
    )

    assert create_response.status_code == 201, create_response.text

    data = create_response.json()
    assert data["finding_id"] == sample_finding["id"]
    assert data["remediation_id"] == sample_remediation["id"]
    assert data["verification_method"] == "manual_review"
    assert data["is_resolved"] is True
    assert data["verified_by"] == "Security Team"
    assert data["verified_at"] is not None

    list_response = client.get(
        f"/api/v1/findings/{sample_finding['id']}/verifications",
        headers=authenticated_user["headers"],
    )

    assert list_response.status_code == 200
    assert len(list_response.json()) == 1
    assert list_response.json()[0]["id"] == data["id"]


def test_get_verification(
    authenticated_user,
    sample_finding,
):
    create_response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/verifications",
        headers=authenticated_user["headers"],
        json={
            "verification_method": "rescan",
            "is_resolved": False,
            "notes": "Issue still exists.",
        },
    )

    assert create_response.status_code == 201, create_response.text
    verification_id = create_response.json()["id"]

    response = client.get(
        f"/api/v1/verifications/{verification_id}",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    assert response.json()["id"] == verification_id
    assert response.json()["is_resolved"] is False


def test_user_cannot_create_verification_for_another_users_finding(
    second_user,
    sample_finding,
):
    response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/verifications",
        headers=second_user["headers"],
        json={
            "verification_method": "rescan",
            "is_resolved": True,
        },
    )

    assert response.status_code == 404


def test_user_cannot_access_another_users_verification(
    authenticated_user,
    second_user,
    sample_finding,
):
    create_response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/verifications",
        headers=authenticated_user["headers"],
        json={
            "verification_method": "version_check",
            "is_resolved": True,
        },
    )

    assert create_response.status_code == 201, create_response.text
    verification_id = create_response.json()["id"]

    response = client.get(
        f"/api/v1/verifications/{verification_id}",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


def test_verification_rejects_remediation_from_another_finding(
    authenticated_user,
    sample_asset,
    sample_vulnerability,
    sample_finding,
    sample_remediation,
):
    other_finding_response = client.post(
        "/api/v1/findings",
        headers=authenticated_user["headers"],
        json={
            "asset_id": sample_asset["id"],
            "vulnerability_id": sample_vulnerability["id"],
            "status": "open",
            "confidence_score": 0.8,
            "applicability_reason": "Second finding for verification test.",
        },
    )

    assert other_finding_response.status_code == 201, other_finding_response.text
    other_finding_id = other_finding_response.json()["id"]

    response = client.post(
        f"/api/v1/findings/{other_finding_id}/verifications",
        headers=authenticated_user["headers"],
        json={
            "remediation_id": sample_remediation["id"],
            "verification_method": "manual_review",
            "is_resolved": True,
        },
    )

    assert response.status_code == 404


def test_verification_supports_all_four_outcomes(
    authenticated_user,
    sample_finding,
):
    outcomes = [
        "VERIFIED_FIXED",
        "STILL_AFFECTED",
        "UNABLE_TO_VERIFY",
        "NEEDS_REVIEW",
    ]

    for outcome in outcomes:
        response = client.post(
            f"/api/v1/findings/{sample_finding['id']}/verifications",
            headers=authenticated_user["headers"],
            json={
                "verification_method": "manual_review",
                "outcome": outcome,
                "notes": f"Testing {outcome}",
            },
        )

        assert response.status_code == 201, response.text
        data = response.json()
        assert data["outcome"] == outcome
        assert data["is_resolved"] is (outcome == "VERIFIED_FIXED")


def test_legacy_verification_payload_maps_to_outcome(
    authenticated_user,
    sample_finding,
):
    for legacy_value, expected in [
        (True, "VERIFIED_FIXED"),
        (False, "NEEDS_REVIEW"),
    ]:
        response = client.post(
            f"/api/v1/findings/{sample_finding['id']}/verifications",
            headers=authenticated_user["headers"],
            json={
                "verification_method": "rescan",
                "is_resolved": legacy_value,
            },
        )

        assert response.status_code == 201, response.text
        assert response.json()["outcome"] == expected


def test_verification_rejects_conflicting_legacy_boolean(
    authenticated_user,
    sample_finding,
):
    response = client.post(
        f"/api/v1/findings/{sample_finding['id']}/verifications",
        headers=authenticated_user["headers"],
        json={
            "verification_method": "manual_review",
            "outcome": "STILL_AFFECTED",
            "is_resolved": True,
        },
    )

    assert response.status_code == 422
