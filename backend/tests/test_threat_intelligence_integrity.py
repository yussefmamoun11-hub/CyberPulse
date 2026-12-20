import hashlib
import json
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.session import Base
from app.models import ProviderAdvisory, ThreatIntelligenceSource, Vulnerability
from app.services.threat_intelligence.errors import ProviderInvalidResponse
from app.services.threat_intelligence.normalizer import normalize_advisory
from app.services.threat_intelligence.providers import NVDProvider
from app.services.threat_intelligence.repository import persist_advisories

FIXTURE = Path(__file__).parent / "fixtures" / "threat_intelligence" / "nvd_response.json"
FIXTURE_SHA256 = "1a4182ec7f3d61b8879975e7f89dce6cd59dd456e436f2f3d9201c9fba2ea441"


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_known_good_provider_fixture_checksum_and_parse():
    raw = FIXTURE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == FIXTURE_SHA256
    provider = NVDProvider()
    try:
        records = provider.parse_response(json.loads(raw))
    finally:
        provider.close()
    assert len(records) == 1
    assert records[0]["source_name"] == "NVD"
    assert records[0]["native_id"] == "CVE-2025-12345"
    assert records[0]["cve_id"] == "CVE-2025-12345"


def test_rejects_unknown_provider_identity():
    with pytest.raises(ProviderInvalidResponse):
        normalize_advisory(source_name="NVD-UNTRUSTED", native_id="CVE-2025-12345")


def test_rejects_empty_or_whitespace_native_identifier():
    for value in (None, "", "   "):
        with pytest.raises(ProviderInvalidResponse):
            normalize_advisory(source_name="NVD", native_id=value)


def test_rejects_malformed_cve_identifier():
    with pytest.raises(ProviderInvalidResponse):
        normalize_advisory(source_name="NVD", native_id="bad-id", cve_id="CVE-25-123")


def test_rejects_unknown_severity_instead_of_silently_downgrading():
    with pytest.raises(ProviderInvalidResponse):
        normalize_advisory(source_name="GitHub Security Advisories", native_id="GHSA-abcd-1234", severity="urgent")


def test_rejects_cvss_score_outside_standard_range():
    with pytest.raises(ProviderInvalidResponse):
        normalize_advisory(source_name="NVD", native_id="CVE-2025-12345", cve_id="CVE-2025-12345", cvss_score=11.0)


def test_replayed_advisory_is_upserted_not_duplicated(db_session):
    advisory = {
        "native_id": "GHSA-replay-1234",
        "cve_id": None,
        "title": "Replay fixture",
        "summary": "Original summary",
        "severity": "medium",
        "affected_ranges": [],
        "aliases": [],
        "references": [],
        "provider_data": {"fixture": True},
    }
    first = persist_advisories(db_session, "GitHub Security Advisories", [advisory])
    second = persist_advisories(db_session, "GitHub Security Advisories", [{**advisory, "summary": "Updated summary", "severity": "critical"}])
    assert first["inserted"] == 1
    assert second["inserted"] == 0 and second["updated"] == 1
    assert db_session.query(ProviderAdvisory).filter_by(native_id="GHSA-replay-1234").count() == 1
    record = db_session.query(ProviderAdvisory).filter_by(native_id="GHSA-replay-1234").one()
    assert record.summary == "Updated summary"
    assert record.severity == "critical"
    assert db_session.query(ThreatIntelligenceSource).filter_by(name="GitHub Security Advisories").count() == 1
    assert db_session.query(Vulnerability).count() == 0
