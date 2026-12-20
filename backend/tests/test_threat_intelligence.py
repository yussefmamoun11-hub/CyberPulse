
from datetime import date, datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.session import Base
from app.core.config import settings
from app.models import ProviderAdvisory, ThreatIntelligenceSource, Vulnerability
from app.services.threat_intelligence.base import BaseProvider
from app.services.threat_intelligence.errors import (
    ProviderHTTPError,
    ProviderInvalidResponse,
    ProviderRateLimitError,
    ProviderTimeoutError,
)
from app.services.threat_intelligence.providers import (
    CISAKEVProvider,
    GitHubAdvisoriesProvider,
    NVDProvider,
    OSVProvider,
)
from app.services.threat_intelligence.repository import persist_advisories
from app.tasks import threat_intelligence as task_module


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


def make_client(handler):
    return httpx.Client(
        transport=httpx.MockTransport(handler),
        follow_redirects=True,
    )


def nvd_item(cve_id="CVE-2025-12345"):
    return {
        "cve": {
            "id": cve_id,
            "descriptions": [
                {"lang": "en", "value": "Test vulnerability"},
            ],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "type": "Primary",
                        "cvssData": {
                            "baseScore": 9.8,
                            "baseSeverity": "CRITICAL",
                            "vectorString": "CVSS:3.1/AV:N/AC:L",
                        },
                    }
                ]
            },
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "criteria": (
                                        "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"
                                    )
                                }
                            ]
                        }
                    ]
                }
            ],
            "references": [
                {"url": "https://example.com/advisory"},
            ],
            "published": "2025-01-01T10:00:00.000Z",
            "lastModified": "2025-01-02T10:00:00.000Z",
        }
    }


def osv_item(advisory_id="GHSA-test-1234"):
    return {
        "id": advisory_id,
        "aliases": ["CVE-2025-12345"],
        "summary": "OSV test advisory",
        "details": "Detailed OSV description",
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {
                    "ecosystem": "PyPI",
                    "name": "sample-package",
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "2.0.0"},
                        ],
                    }
                ],
                "versions": ["1.0.0"],
            }
        ],
        "references": [
            {"type": "WEB", "url": "https://example.com/osv"},
        ],
        "published": "2025-01-01T10:00:00Z",
        "modified": "2025-01-02T10:00:00Z",
    }


def github_item(ghsa_id="GHSA-abcd-1234"):
    return {
        "ghsa_id": ghsa_id,
        "cve_id": "CVE-2025-12345",
        "summary": "GitHub test advisory",
        "description": "GitHub advisory description",
        "severity": "high",
        "cvss": {
            "score": 8.5,
            "vector_string": "CVSS:3.1/AV:N/AC:L",
        },
        "vulnerabilities": [
            {
                "package": {
                    "ecosystem": "npm",
                    "name": "sample-package",
                },
                "vulnerable_version_range": "< 2.0.0",
                "first_patched_version": {"identifier": "2.0.0"},
            }
        ],
        "references": [
            {"url": "https://example.com/github-advisory"},
        ],
        "published_at": "2025-01-01T10:00:00Z",
        "updated_at": "2025-01-02T10:00:00Z",
    }


# =========================
# NVD PROVIDER TESTS
# =========================

def test_nvd_parse_and_normalize():
    provider = NVDProvider(
        client=make_client(lambda request: httpx.Response(200, json={})),
    )

    try:
        record = provider.parse_cve(nvd_item())

        assert record["native_id"] == "CVE-2025-12345"
        assert record["cve_id"] == "CVE-2025-12345"
        assert record["severity"] == "critical"
        assert record["cvss_score"] == 9.8
        assert record["summary"] == "Test vulnerability"
        assert len(record["affected_cpes"]) == 1
        assert record["references"] == [
            "https://example.com/advisory"
        ]
        assert record["published_at"] is not None
    finally:
        provider.client.close()


def test_nvd_fetch_pagination_and_incremental_parameters():
    requested = []

    def handler(request):
        params = parse_qs(urlparse(str(request.url)).query)
        requested.append(params)

        if params.get("startIndex") == ["0"]:
            return httpx.Response(
                200,
                json={
                    "totalResults": 2,
                    "vulnerabilities": [nvd_item("CVE-2025-00001")],
                },
            )

        return httpx.Response(
            200,
            json={
                "totalResults": 2,
                "vulnerabilities": [nvd_item("CVE-2025-00002")],
            },
        )

    provider = NVDProvider(client=make_client(handler))

    try:
        records = provider.fetch(
            results_per_page=1,
            last_mod_start_date="2025-01-01T00:00:00.000",
            last_mod_end_date="2025-01-10T00:00:00.000",
            page_delay_seconds=0,
            sort_by="publishDate",
        )

        assert len(records) == 2
        assert records[0]["cve_id"] == "CVE-2025-00001"
        assert records[1]["cve_id"] == "CVE-2025-00002"
        assert len(requested) == 2
        assert requested[0]["lastModStartDate"] == [
            "2025-01-01T00:00:00.000"
        ]
        assert requested[0]["sortBy"] == ["publishDate"]
    finally:
        provider.client.close()


def test_nvd_fetch_applies_default_rate_limit_delay():
    requested_pages = []
    delays = []

    def handler(request):
        page_start = int(request.url.params["startIndex"])
        requested_pages.append(page_start)

        if page_start == 0:
            return httpx.Response(
                200,
                json={
                    "totalResults": 2,
                    "vulnerabilities": [nvd_item("CVE-2025-00011")],
                },
            )

        return httpx.Response(
            200,
            json={
                "totalResults": 2,
                "vulnerabilities": [nvd_item("CVE-2025-00012")],
            },
        )

    provider = NVDProvider(client=make_client(handler))

    try:
        records = provider.fetch(
            results_per_page=1,
            sleep=delays.append,
        )

        assert len(records) == 2
        assert requested_pages == [0, 1]
        expected_delay = 0.7 if settings.NVD_API_KEY else 6.2
        assert delays == [expected_delay]
    finally:
        provider.client.close()


def test_nvd_lookup():
    def handler(request):
        assert request.url.params["cveId"] == "CVE-2025-12345"
        return httpx.Response(
            200,
            json={
                "totalResults": 1,
                "vulnerabilities": [nvd_item()],
            },
        )

    provider = NVDProvider(client=make_client(handler))

    try:
        record = provider.lookup("CVE-2025-12345")
        assert record["native_id"] == "CVE-2025-12345"
    finally:
        provider.client.close()


# =========================
# CISA KEV PROVIDER TESTS
# =========================

def test_cisa_parse_and_normalize():
    provider = CISAKEVProvider(
        client=make_client(lambda request: httpx.Response(200, json={})),
    )

    try:
        record = provider.parse_vulnerability({
            "cveID": "CVE-2025-12345",
            "vulnerabilityName": "Test exploited vulnerability",
            "shortDescription": "CISA test description",
            "dateAdded": "2025-01-01",
            "dueDate": "2025-02-01",
        })

        assert record["native_id"] == "CVE-2025-12345"
        assert record["known_exploited"] is True
        assert record["date_added"] == date(2025, 1, 1)
        assert record["due_date"] == date(2025, 2, 1)
        assert provider.BASE_URL in record["references"]
    finally:
        provider.client.close()


def test_cisa_fetch_and_lookup():
    payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2025-12345",
                "vulnerabilityName": "Test vulnerability",
                "dateAdded": "2025-01-01",
                "dueDate": "2025-02-01",
            }
        ]
    }

    provider = CISAKEVProvider(
        client=make_client(
            lambda request: httpx.Response(200, json=payload)
        ),
    )

    try:
        records = provider.fetch()
        assert len(records) == 1

        found = provider.lookup("cve-2025-12345")
        assert found["cve_id"] == "CVE-2025-12345"

        missing = provider.lookup("CVE-2099-00000")
        assert missing is None
    finally:
        provider.client.close()


# =========================
# OSV PROVIDER TESTS
# =========================

def test_osv_parse_and_normalize():
    provider = OSVProvider(
        client=make_client(lambda request: httpx.Response(200, json={})),
    )

    try:
        record = provider.parse_vulnerability(osv_item())

        assert record["native_id"] == "GHSA-test-1234"
        assert record["cve_id"] == "CVE-2025-12345"
        assert record["severity"] == "high"
        assert record["package_ecosystem"] == "PyPI"
        assert record["package_name"] == "sample-package"
        assert len(record["affected_ranges"]) == 1
        assert record["references"] == ["https://example.com/osv"]
    finally:
        provider.client.close()


def test_osv_query_package():
    def handler(request):
        assert request.url.path == "/v1/query"
        body = request.read().decode()
        assert "sample-package" in body
        assert "PyPI" in body

        return httpx.Response(
            200,
            json={"vulns": [osv_item()]},
        )

    provider = OSVProvider(client=make_client(handler))

    try:
        records = provider.query_package(
            ecosystem="PyPI",
            package_name="sample-package",
            version="1.0.0",
        )

        assert len(records) == 1
        assert records[0]["native_id"] == "GHSA-test-1234"
    finally:
        provider.client.close()


def test_osv_query_batch_handles_empty_results():
    def handler(request):
        assert request.url.path == "/v1/querybatch"

        return httpx.Response(
            200,
            json={
                "results": [
                    {"vulns": [osv_item()]},
                    {},
                    None,
                ]
            },
        )

    provider = OSVProvider(client=make_client(handler))

    try:
        records = provider.query_batch([
            {"package": {"ecosystem": "PyPI", "name": "sample-package"}},
            {"package": {"ecosystem": "npm", "name": "another-package"}},
        ])

        assert len(records) == 1
        assert records[0]["native_id"] == "GHSA-test-1234"
    finally:
        provider.client.close()


# =========================
# GITHUB PROVIDER TESTS
# =========================

def test_github_parse_and_normalize():
    provider = GitHubAdvisoriesProvider(
        client=make_client(lambda request: httpx.Response(200, json=[])),
    )

    try:
        record = provider.parse_advisory(github_item())

        assert record["native_id"] == "GHSA-abcd-1234"
        assert record["cve_id"] == "CVE-2025-12345"
        assert record["severity"] == "high"
        assert record["cvss_score"] == 8.5
        assert record["package_ecosystem"] == "npm"
        assert record["package_name"] == "sample-package"
        assert len(record["affected_ranges"]) == 1
    finally:
        provider.client.close()


def test_github_parse_accepts_string_and_object_references():
    provider = GitHubAdvisoriesProvider(
        client=make_client(lambda request: httpx.Response(200, json=[])),
    )

    try:
        item = github_item()
        item["references"] = [
            "https://example.com/string-reference",
            {"url": "https://example.com/object-reference"},
            "",
            {"title": "Reference without URL"},
        ]

        record = provider.parse_advisory(item)

        assert record["references"] == [
            "https://example.com/string-reference",
            "https://example.com/object-reference",
        ]
    finally:
        provider.client.close()


def test_github_fetch_pagination():
    requested_pages = []

    def handler(request):
        page = int(request.url.params["page"])
        requested_pages.append(page)

        if page == 1:
            return httpx.Response(200, json=[github_item("GHSA-page-001")])

        if page == 2:
            return httpx.Response(200, json=[github_item("GHSA-page-002")])

        return httpx.Response(200, json=[])

    provider = GitHubAdvisoriesProvider(client=make_client(handler))

    try:
        records = provider.fetch(per_page=1)

        assert len(records) == 2
        assert requested_pages == [1, 2, 3]
    finally:
        provider.client.close()


def test_github_lookup():
    def handler(request):
        assert request.url.path.endswith("/GHSA-abcd-1234")
        return httpx.Response(200, json=github_item())

    provider = GitHubAdvisoriesProvider(client=make_client(handler))

    try:
        record = provider.lookup("GHSA-abcd-1234")
        assert record["native_id"] == "GHSA-abcd-1234"
    finally:
        provider.client.close()


# =========================
# COMMON HTTP ERROR TESTS
# =========================

def test_provider_rate_limit_429():
    provider = BaseProvider(
        client=make_client(
            lambda request: httpx.Response(
                429,
                headers={"Retry-After": "60"},
                json={"message": "rate limited"},
            )
        )
    )

    try:
        with pytest.raises(ProviderRateLimitError) as exc:
            provider.get("https://example.com")

        assert exc.value.retry_after == "60"
    finally:
        provider.client.close()


def test_github_rate_limit_403():
    provider = BaseProvider(
        client=make_client(
            lambda request: httpx.Response(
                403,
                headers={"X-RateLimit-Remaining": "0"},
                json={"message": "API rate limit exceeded"},
            )
        )
    )

    try:
        with pytest.raises(ProviderRateLimitError):
            provider.get("https://api.github.com/advisories")
    finally:
        provider.client.close()


def test_provider_http_error():
    provider = BaseProvider(
        client=make_client(
            lambda request: httpx.Response(500, json={"error": "server"})
        )
    )

    try:
        with pytest.raises(ProviderHTTPError) as exc:
            provider.get("https://example.com")

        assert exc.value.status_code == 500
    finally:
        provider.client.close()


def test_provider_invalid_json():
    provider = BaseProvider(
        client=make_client(
            lambda request: httpx.Response(
                200,
                content=b"not valid json",
            )
        )
    )

    try:
        with pytest.raises(ProviderInvalidResponse):
            provider.get("https://example.com")
    finally:
        provider.client.close()


def test_provider_timeout():
    def handler(request):
        raise httpx.ReadTimeout("simulated timeout", request=request)

    provider = BaseProvider(client=make_client(handler))

    try:
        with pytest.raises(ProviderTimeoutError):
            provider.get("https://example.com")
    finally:
        provider.client.close()


# =========================
# PERSISTENCE TESTS
# =========================

def test_persist_advisories_insert_and_update(db_session):
    first_advisory = {
        "native_id": "GHSA-test-1234",
        "cve_id": "CVE-2025-12345",
        "title": "Test vulnerability",
        "summary": "Initial description",
        "severity": "high",
        "cvss_score": 8.5,
        "cvss_vector": "CVSS:3.1/AV:N",
        "affected_cpes": ["cpe:2.3:a:vendor:product:1.0"],
        "affected_ranges": [{"fixed": "2.0.0"}],
        "aliases": ["CVE-2025-12345"],
        "references": ["https://example.com/first"],
        "provider_data": {"version": 1},
    }

    inserted_result = persist_advisories(
        db_session,
        "OSV",
        [first_advisory],
    )

    assert inserted_result["inserted"] == 1
    assert inserted_result["updated"] == 0

    record = (
        db_session.query(ProviderAdvisory)
        .filter_by(native_id="GHSA-test-1234")
        .one()
    )

    assert record.summary == "Initial description"

    updated_advisory = {
        **first_advisory,
        "summary": "Updated description",
        "severity": "critical",
        "references": [
            "https://example.com/first",
            "https://example.com/second",
        ],
        "provider_data": {"version": 2},
    }

    updated_result = persist_advisories(
        db_session,
        "OSV",
        [updated_advisory],
    )

    assert updated_result["inserted"] == 0
    assert updated_result["updated"] == 1

    db_session.expire_all()

    record = (
        db_session.query(ProviderAdvisory)
        .filter_by(native_id="GHSA-test-1234")
        .one()
    )

    vulnerability = (
        db_session.query(Vulnerability)
        .filter_by(cve_id="CVE-2025-12345")
        .one()
    )

    assert record.summary == "Updated description"
    assert record.severity == "critical"
    assert len(record.references) == 2
    assert record.provider_data["version"] == 2
    assert vulnerability.severity == "high"
    assert len(
        db_session.query(ProviderAdvisory).all()
    ) == 1


def test_persist_advisory_without_cve(db_session):
    advisory = {
        "native_id": "GHSA-no-cve-1234",
        "cve_id": None,
        "title": "GHSA without CVE",
        "summary": "Advisory without a CVE identifier",
        "severity": "medium",
        "affected_ranges": [],
        "aliases": [],
        "references": [],
        "provider_data": {"source": "github"},
    }

    result = persist_advisories(
        db_session,
        "GitHub Security Advisories",
        [advisory],
    )

    assert result["inserted"] == 1

    record = (
        db_session.query(ProviderAdvisory)
        .filter_by(native_id="GHSA-no-cve-1234")
        .one()
    )

    assert record.cve_id is None
    assert record.vulnerability_id is None
    assert db_session.query(Vulnerability).count() == 0


def test_persist_advisory_with_missing_severity_and_summary(db_session):
    advisory = {
        "native_id": "CVE-2025-99999",
        "cve_id": "CVE-2025-99999",
        "title": "CVE-2025-99999",
        "summary": None,
        "severity": None,
        "affected_ranges": [],
        "aliases": [],
        "references": [],
        "provider_data": {},
    }

    result = persist_advisories(
        db_session,
        "NVD",
        [advisory],
    )

    assert result["inserted"] == 1

    vulnerability = (
        db_session.query(Vulnerability)
        .filter_by(cve_id="CVE-2025-99999")
        .one()
    )

    assert vulnerability.description == "CVE-2025-99999"
    assert vulnerability.severity == "unknown"


# =========================
# NVD WORKER CHECKPOINT TESTS
# =========================

def test_nvd_initial_sync_backfills_last_365_days_in_api_compatible_windows(
    monkeypatch,
):
    current_time = datetime(2026, 12, 20, tzinfo=timezone.utc)

    class FakeQuery:
        def filter(self, *args):
            return self

        def first(self):
            return None

    class FakeDB:
        closed = False

        def query(self, model):
            assert model is ThreatIntelligenceSource
            return FakeQuery()

        def close(self):
            self.closed = True

    fake_db = FakeDB()
    monkeypatch.setattr(task_module, "SessionLocal", lambda: fake_db)
    monkeypatch.setattr(task_module, "utcnow", lambda: current_time)

    class FakeProvider:
        def __init__(self):
            self.calls = []

        def fetch(self, **kwargs):
            self.calls.append(kwargs)
            return [{"native_id": f"CVE-2026-{len(self.calls):05d}"}]

    provider = FakeProvider()
    records = task_module._fetch_records("nvd", provider)

    assert len(records) == 4
    assert len(provider.calls) == 4
    assert fake_db.closed is True

    parsed_windows = [
        (
            datetime.fromisoformat(
                call["last_mod_start_date"].replace("Z", "+00:00")
            ),
            datetime.fromisoformat(
                call["last_mod_end_date"].replace("Z", "+00:00")
            ),
        )
        for call in provider.calls
    ]

    expected_start = current_time - timedelta(days=365)
    assert parsed_windows[0][0] == expected_start
    assert parsed_windows[-1][1] == current_time

    for start, end in parsed_windows:
        assert end > start
        assert end - start <= timedelta(days=120)

    for previous, current in zip(parsed_windows, parsed_windows[1:]):
        assert previous[1] == current[0]


def test_nvd_incremental_sync_splits_windows_to_api_limit(monkeypatch):
    checkpoint = datetime(2025, 1, 1, tzinfo=timezone.utc)
    current_time = checkpoint + timedelta(days=250)

    class FakeQuery:
        def filter(self, *args):
            return self

        def first(self):
            return type(
                "Source",
                (),
                {"last_synced_at": checkpoint},
            )()

    class FakeDB:
        closed = False

        def query(self, model):
            assert model is ThreatIntelligenceSource
            return FakeQuery()

        def close(self):
            self.closed = True

    fake_db = FakeDB()
    monkeypatch.setattr(task_module, "SessionLocal", lambda: fake_db)
    monkeypatch.setattr(task_module, "utcnow", lambda: current_time)

    class FakeProvider:
        def __init__(self):
            self.calls = []

        def fetch(self, **kwargs):
            self.calls.append(kwargs)
            return [{"native_id": f"page-{len(self.calls)}"}]

    provider = FakeProvider()
    records = task_module._fetch_records("nvd", provider)

    assert len(records) == 3
    assert len(provider.calls) == 3
    assert fake_db.closed is True

    parsed_windows = [
        (
            datetime.fromisoformat(
                call["last_mod_start_date"].replace("Z", "+00:00")
            ),
            datetime.fromisoformat(
                call["last_mod_end_date"].replace("Z", "+00:00")
            ),
        )
        for call in provider.calls
    ]

    for start, end in parsed_windows:
        assert end > start
        assert end - start <= timedelta(days=120)

    assert parsed_windows[0][0] == checkpoint - timedelta(minutes=5)
    assert parsed_windows[-1][1] == current_time
    assert parsed_windows[0][1] == parsed_windows[1][0]
    assert parsed_windows[1][1] == parsed_windows[2][0]


def test_nvd_incremental_sync_handles_naive_database_timestamp(monkeypatch):
    checkpoint = datetime(2026, 1, 1)
    current_time = datetime(2026, 1, 2, tzinfo=timezone.utc)

    class FakeQuery:
        def filter(self, *args):
            return self

        def first(self):
            return type(
                "Source",
                (),
                {"last_synced_at": checkpoint},
            )()

    class FakeDB:
        def query(self, model):
            return FakeQuery()

        def close(self):
            pass

    monkeypatch.setattr(task_module, "SessionLocal", FakeDB)
    monkeypatch.setattr(task_module, "utcnow", lambda: current_time)

    class FakeProvider:
        def __init__(self):
            self.calls = []

        def fetch(self, **kwargs):
            self.calls.append(kwargs)
            return []

    provider = FakeProvider()
    task_module._fetch_records("nvd", provider)

    assert len(provider.calls) == 1
    assert provider.calls[0]["last_mod_start_date"].endswith("Z")
    assert provider.calls[0]["last_mod_end_date"].endswith("Z")


def test_partial_advisory_persistence_does_not_advance_provider_checkpoint(
    db_session,
):
    result = persist_advisories(
        db_session,
        "NVD",
        [{"title": "Missing native identifier"}],
    )

    assert result["failed"] == 1

    source = (
        db_session.query(ThreatIntelligenceSource)
        .filter_by(name="NVD")
        .one()
    )
    assert source.last_synced_at is None
