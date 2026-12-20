import uuid

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.session import Base
from app.models import (
    Asset,
    BackgroundJob,
    Finding,
    SoftwareVersion,
    Technology,
    User,
    Vulnerability,
)
from app.models.conversations_and_actions import Alert
from app.models.vulnerabilities_and_findings import Evidence
from app.services.proactive_monitoring import (
    describe_cpe_match,
    scan_assets,
)
from app.tasks import proactive_monitoring as task_module
from app.tasks.celery_app import celery_app


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)

    TestingSession = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )
    session = TestingSession()

    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture
def inventory(db_session):
    user = User(
        email=f"monitor-{uuid.uuid4().hex}@example.com",
        full_name="Monitoring Test",
        hashed_password="not-a-real-password",
    )
    db_session.add(user)
    db_session.flush()

    asset = Asset(
        name="Monitoring Test Server",
        asset_type="server",
        owner_id=user.id,
    )
    technology = Technology(
        name=f"Test Product {uuid.uuid4().hex}",
        category="library",
        vendor="vendor",
    )
    db_session.add_all([asset, technology])
    db_session.flush()

    software = SoftwareVersion(
        asset_id=asset.id,
        technology_id=technology.id,
        version="1.0",
        cpe="cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*",
    )
    db_session.add(software)
    db_session.flush()

    vulnerability = Vulnerability(
        cve_id=f"CVE-2026-{uuid.uuid4().hex[:8]}",
        title="Monitoring Test Vulnerability",
        description="Test vulnerability description",
        severity="critical",
        affected_cpes=[
            "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"
        ],
    )
    db_session.add(vulnerability)
    db_session.commit()

    return {
        "user": user,
        "asset": asset,
        "technology": technology,
        "software": software,
        "vulnerability": vulnerability,
    }


def test_scan_creates_finding_and_critical_alert(db_session, inventory):
    stats = scan_assets(db_session)

    finding = (
        db_session.query(Finding)
        .filter_by(
            asset_id=inventory["asset"].id,
            vulnerability_id=inventory["vulnerability"].id,
            software_version_id=inventory["software"].id,
        )
        .one()
    )

    alert = (
        db_session.query(Alert)
        .filter(Alert.finding_id == finding.id)
        .one()
    )
    evidence = (
        db_session.query(Evidence)
        .filter_by(finding_id=finding.id)
        .one()
    )

    assert stats == {
        "processed_records": 1,
        "findings_created": 1,
        "evidence_created": 1,
        "alerts_created": 1,
    }
    assert evidence.evidence_type == "cpe_match"
    assert evidence.source_tool == "CyberPulse CPE Matcher"
    assert evidence.structured_data["installed_cpe"] == inventory["software"].cpe
    assert evidence.structured_data["matched_affected_cpe"] == (
        inventory["vulnerability"].affected_cpes[0]
    )
    assert evidence.structured_data["cve_id"] == inventory["vulnerability"].cve_id
    assert "not evidence of an external host scan" in (
        evidence.structured_data["assessment_scope"]
    )
    assert evidence.structured_data["match_result"] == "deterministic_rule_match"
    assert evidence.structured_data["match_specificity"] == "wildcard"
    assert "version" in evidence.structured_data["wildcard_attributes"]
    assert "exploit likelihood" in evidence.structured_data["confidence_semantics"]
    assert finding.status == "open"
    assert finding.applicability_status == "affected"
    assert finding.confidence_score == 1.0
    assert alert.severity == "critical"
    assert alert.title.startswith("Proactive monitoring:")
    assert alert.is_acknowledged is False


def test_scan_does_not_create_alert_for_low_severity(db_session, inventory):
    inventory["vulnerability"].severity = "medium"
    db_session.commit()

    stats = scan_assets(db_session)

    assert stats["findings_created"] == 1
    assert stats["alerts_created"] == 0
    assert db_session.query(Finding).count() == 1
    assert db_session.query(Alert).count() == 0


def test_scan_does_not_duplicate_findings_or_alerts(db_session, inventory):
    first = scan_assets(db_session)
    second = scan_assets(db_session)

    assert first["findings_created"] == 1
    assert first["alerts_created"] == 1
    assert second["findings_created"] == 0
    assert first["evidence_created"] == 1
    assert second["evidence_created"] == 0
    assert second["alerts_created"] == 0
    assert db_session.query(Finding).count() == 1
    assert db_session.query(Evidence).count() == 1
    assert db_session.query(Alert).count() == 1


def test_scan_preserves_manual_finding_and_alert_state(db_session, inventory):
    scan_assets(db_session)

    finding = db_session.query(Finding).one()
    alert = db_session.query(Alert).one()

    finding.status = "confirmed"
    alert.is_acknowledged = True
    db_session.commit()

    second = scan_assets(db_session)

    db_session.refresh(finding)
    db_session.refresh(alert)

    assert second["findings_created"] == 0
    assert second["evidence_created"] == 0
    assert second["alerts_created"] == 0
    assert finding.status == "confirmed"
    assert alert.is_acknowledged is True


def test_scan_ignores_unowned_assets(db_session, inventory):
    inventory["asset"].owner_id = None
    db_session.commit()

    stats = scan_assets(db_session)

    assert stats["processed_records"] == 0
    assert stats["findings_created"] == 0
    assert stats["evidence_created"] == 0
    assert stats["alerts_created"] == 0


def test_task_registers_and_runs_every_six_hours():
    assert "proactive_monitoring.scan_assets" in celery_app.tasks

    schedule_entry = celery_app.conf.beat_schedule[
        "proactive-monitoring-every-configured-interval"
    ]

    assert schedule_entry["task"] == "proactive_monitoring.scan_assets"
    assert schedule_entry["schedule"].run_every.total_seconds() == 6 * 60 * 60


def test_task_records_successful_background_job(db_session, monkeypatch):
    monkeypatch.setattr(
        task_module,
        "SessionLocal",
        lambda: sessionmaker(bind=db_session.get_bind())(),
    )

    monkeypatch.setattr(
        task_module,
        "scan_assets",
        lambda db: {
            "processed_records": 4,
            "findings_created": 2,
            "evidence_created": 2,
            "alerts_created": 1,
        },
    )

    result = task_module.run_proactive_monitoring.run()

    job = (
        db_session.query(BackgroundJob)
        .filter_by(id=result["job_id"])
        .one()
    )

    assert result["processed_records"] == 4
    assert result["findings_created"] == 2
    assert result["evidence_created"] == 2
    assert result["alerts_created"] == 1
    assert job.provider == "Proactive Monitoring"
    assert job.status == "success"
    assert job.processed_records == 4
    assert job.failed_records == 0
    assert job.end_time is not None


def test_task_records_failure_in_background_job(db_session, monkeypatch):
    monkeypatch.setattr(
        task_module,
        "SessionLocal",
        lambda: sessionmaker(bind=db_session.get_bind())(),
    )

    def fail_scan(db):
        raise RuntimeError("Simulated monitoring failure")

    monkeypatch.setattr(task_module, "scan_assets", fail_scan)

    with pytest.raises(RuntimeError, match="Simulated monitoring failure"):
        task_module.run_proactive_monitoring.run()

    job = (
        db_session.query(BackgroundJob)
        .filter_by(provider="Proactive Monitoring")
        .one()
    )

    assert job.status == "failed"
    assert job.failed_records == 1
    assert "Simulated monitoring failure" in job.error_summary
    assert job.end_time is not None


def test_cpe_match_metadata_identifies_exact_match():
    metadata = describe_cpe_match(
        "cpe:2.3:a:vendor:product:1.0:update:edition:en:sw:linux:x86:other"
    )

    assert metadata["match_specificity"] == "exact"
    assert metadata["wildcard_attributes"] == []


def test_cpe_match_metadata_identifies_explicit_wildcards():
    metadata = describe_cpe_match(
        "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"
    )

    assert metadata["match_specificity"] == "wildcard"
    assert "version" in metadata["explicit_wildcard_attributes"]
    assert "version" in metadata["wildcard_attributes"]


def test_cpe_22_metadata_identifies_implicit_wildcards():
    metadata = describe_cpe_match("cpe:/a:vendor:product:1.0")

    assert metadata["match_specificity"] == "wildcard"
    assert metadata["implicit_wildcard_attributes"] == [
        "update",
        "edition",
        "language",
        "sw_edition",
        "target_sw",
        "target_hw",
        "other",
    ]
