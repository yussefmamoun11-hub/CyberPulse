
import uuid

import pytest
from fastapi.testclient import TestClient

from app.api.routes import background_jobs
from app.database.session import SessionLocal
from app.main import app
from app.models.identity_and_assets import User
from app.models.vulnerabilities_and_findings import BackgroundJob

from app.services.threat_intelligence.errors import (
    ProviderHTTPError,
    ProviderTimeoutError,
)

from app.tasks import threat_intelligence as task_module


client = TestClient(app)


@pytest.fixture
def authenticated_user():
    email = f"background-{uuid.uuid4().hex}@example.com"
    password = "TestPassword123"
    job_ids = []

    registration = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "full_name": "Background Job Tester",
            "password": password,
        },
    )

    assert registration.status_code == 201

    login = client.post(
        "/api/v1/auth/login",
        json={
            "email": email,
            "password": password,
        },
    )

    assert login.status_code == 200

    token = login.json()["access_token"]

    yield {
        "headers": {"Authorization": f"Bearer {token}"},
        "email": email,
        "job_ids": job_ids,
    }

    db = SessionLocal()

    try:
        if job_ids:
            db.query(BackgroundJob).filter(
                BackgroundJob.id.in_(job_ids)
            ).delete(synchronize_session=False)

        db.query(User).filter(
            User.email == email
        ).delete(synchronize_session=False)

        db.commit()

    finally:
        db.close()


@pytest.mark.parametrize(
    "path,task_name,payload,provider",
    [
        (
            "/api/v1/background-jobs/sync/nvd",
            "sync_nvd",
            None,
            "NVD",
        ),
        (
            "/api/v1/background-jobs/sync/cisa-kev",
            "sync_cisa_kev",
            None,
            "CISA KEV",
        ),
        (
            "/api/v1/background-jobs/sync/osv",
            "sync_osv",
            {"queries": [{"package": {"name": "requests"}}]},
            "OSV",
        ),
        (
            "/api/v1/background-jobs/sync/github",
            "sync_github_advisories",
            None,
            "GitHub Security Advisories",
        ),
        (
            "/api/v1/background-jobs/normalize",
            "normalize_advisories",
            None,
            "Data Normalization",
        ),
        (
            "/api/v1/background-jobs/deduplicate",
            "deduplicate_advisories",
            None,
            "Deduplication",
        ),
    ],
)
def test_enqueue_background_jobs(
    authenticated_user,
    monkeypatch,
    path,
    task_name,
    payload,
    provider,
):
    captured = {}

    def fake_apply_async(*, args, task_id):
        captured["args"] = args
        captured["task_id"] = task_id

    task = getattr(background_jobs, task_name)

    monkeypatch.setattr(
        task,
        "apply_async",
        fake_apply_async,
    )

    if payload is None:
        response = client.post(
            path,
            headers=authenticated_user["headers"],
        )
    else:
        response = client.post(
            path,
            json=payload,
            headers=authenticated_user["headers"],
        )

    assert response.status_code == 202

    data = response.json()

    assert data["provider"] == provider
    assert data["status"] == "queued"
    assert data["processed_records"] == 0
    assert data["failed_records"] == 0
    assert data["job_id"]

    authenticated_user["job_ids"].append(data["job_id"])

    assert captured["task_id"] == data["job_id"]
    assert captured["args"][0] == data["job_id"]

    if task_name == "sync_osv":
        assert captured["args"][1] == payload["queries"]
    else:
        assert len(captured["args"]) == 1


def test_background_job_requires_authentication():
    response = client.post(
        "/api/v1/background-jobs/sync/nvd"
    )

    assert response.status_code in (401, 403)


def test_list_background_jobs_requires_authentication():
    response = client.get(
        "/api/v1/background-jobs"
    )

    assert response.status_code in (401, 403)


def test_get_background_job_requires_authentication():
    response = client.get(
        "/api/v1/background-jobs/test-job-id"
    )

    assert response.status_code in (401, 403)


def test_osv_requires_at_least_one_query(
    authenticated_user,
):
    response = client.post(
        "/api/v1/background-jobs/sync/osv",
        json={"queries": []},
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 422


def test_list_and_get_background_job(
    authenticated_user,
    monkeypatch,
):
    monkeypatch.setattr(
        background_jobs.sync_nvd,
        "apply_async",
        lambda **kwargs: None,
    )

    created = client.post(
        "/api/v1/background-jobs/sync/nvd",
        headers=authenticated_user["headers"],
    )

    assert created.status_code == 202

    job_id = created.json()["job_id"]
    authenticated_user["job_ids"].append(job_id)

    detail = client.get(
        f"/api/v1/background-jobs/{job_id}",
        headers=authenticated_user["headers"],
    )

    assert detail.status_code == 200
    assert detail.json()["job_id"] == job_id
    assert detail.json()["provider"] == "NVD"
    assert detail.json()["status"] == "queued"

    listing = client.get(
        "/api/v1/background-jobs",
        headers=authenticated_user["headers"],
    )

    assert listing.status_code == 200
    assert any(
        item["job_id"] == job_id
        for item in listing.json()
    )


def test_get_nonexistent_background_job(
    authenticated_user,
):
    response = client.get(
        "/api/v1/background-jobs/nonexistent-job-id",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 404


def test_enqueue_failure_marks_job_as_failed(
    authenticated_user,
    monkeypatch,
):
    def fail_enqueue(**kwargs):
        raise RuntimeError("Redis internal details")

    monkeypatch.setattr(
        background_jobs.sync_nvd,
        "apply_async",
        fail_enqueue,
    )

    response = client.post(
        "/api/v1/background-jobs/sync/nvd",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 503

    db = SessionLocal()

    try:
        job = (
            db.query(BackgroundJob)
            .filter(BackgroundJob.provider == "NVD")
            .order_by(BackgroundJob.created_at.desc())
            .first()
        )

        assert job is not None
        assert job.status == "failed"
        assert job.end_time is not None
        assert job.error_summary == (
            "Unable to enqueue background task."
        )

    finally:
        db.close()


def test_nvd_sync_uses_dedicated_extended_time_limits():
    assert (
        task_module.sync_nvd.soft_time_limit
        == task_module.settings.NVD_TASK_SOFT_TIME_LIMIT_SECONDS
    )
    assert (
        task_module.sync_nvd.time_limit
        == task_module.settings.NVD_TASK_TIME_LIMIT_SECONDS
    )


def test_all_six_celery_tasks_are_registered():
    expected = {
        "threat_intelligence.sync_nvd",
        "threat_intelligence.sync_cisa_kev",
        "threat_intelligence.sync_osv",
        "threat_intelligence.sync_github",
        "threat_intelligence.normalize",
        "threat_intelligence.deduplicate",
    }

    registered = set(task_module.celery_app.tasks.keys())

    assert expected.issubset(registered)


def test_osv_records_are_flattened():
    class FakeProvider:
        def query_batch(self, queries):
            return [
                [
                    {"native_id": "OSV-1"},
                    {"native_id": "OSV-2"},
                ],
                None,
                {"native_id": "OSV-3"},
                {"title": "Invalid record"},
            ]

    records = task_module._fetch_records(
        "osv",
        FakeProvider(),
        osv_queries=[{"package": {"name": "requests"}}],
    )

    assert [item["native_id"] for item in records] == [
        "OSV-1",
        "OSV-2",
        "OSV-3",
    ]


def test_osv_fetch_requires_queries():
    class FakeProvider:
        pass

    with pytest.raises(ValueError):
        task_module._fetch_records(
            "osv",
            FakeProvider(),
            osv_queries=None,
        )


def test_transient_errors_are_detected():
    assert task_module._is_transient(
        ProviderTimeoutError("timeout")
    )

    assert task_module._is_transient(
        ProviderHTTPError(
            "server error",
            status_code=503,
        )
    )

    assert not task_module._is_transient(
        ProviderHTTPError(
            "bad request",
            status_code=400,
        )
    )


def test_error_summary_does_not_expose_exception_details():
    secret_message = "token=super-secret-value"

    summary = task_module.safe_error_summary(
        RuntimeError(secret_message)
    )

    assert "RuntimeError" in summary
    assert secret_message not in summary
    assert "super-secret-value" not in summary


@pytest.mark.parametrize(
    "provider_key,provider_name,osv_queries",
    [
        ("cisa_kev", "CISA KEV", None),
        (
            "osv",
            "OSV",
            [{"package": {"ecosystem": "PyPI", "name": "requests"}, "version": "2.31.0"}],
        ),
        ("github_advisories", "GitHub Security Advisories", None),
    ],
)
def test_each_provider_background_worker_fetches_persists_and_closes(
    monkeypatch,
    provider_key,
    provider_name,
    osv_queries,
):
    persisted = {}
    updates = []
    provider_closed = []

    class FakeDB:
        def close(self):
            pass

    class FakeProvider:
        def fetch(self):
            return [{"native_id": f"{provider_key}-advisory-001"}]

        def query_batch(self, queries):
            assert queries == osv_queries
            return [[{"native_id": "GHSA-osv-test-001"}]]

        def close(self):
            provider_closed.append(True)

    monkeypatch.setitem(
        task_module.PROVIDERS,
        provider_key,
        (provider_name, FakeProvider),
    )
    monkeypatch.setattr(task_module, "SessionLocal", FakeDB)
    monkeypatch.setattr(
        task_module,
        "update_job",
        lambda job_id, **kwargs: updates.append(kwargs),
    )
    monkeypatch.setattr(
        task_module,
        "persist_advisories",
        lambda db, name, records: persisted.update({
            "provider": name,
            "records": records,
        }) or {
            "total": len(records),
            "inserted": len(records),
            "updated": 0,
            "failed": 0,
        },
    )

    result = task_module._run_provider_sync(
        provider_key,
        f"test-{provider_key}-job",
        osv_queries=osv_queries,
    )

    assert result["status"] == "success"
    assert result["provider"] == provider_name
    assert result["processed_records"] == 1
    assert result["failed_records"] == 0
    assert persisted["provider"] == provider_name
    assert len(persisted["records"]) == 1
    assert updates[0]["status"] == "running"
    assert updates[-1]["status"] == "success"
    assert provider_closed == [True]


def test_provider_sync_updates_job_status(
    monkeypatch,
):
    updates = []
    provider_closed = []
    provider_calls = []
    current_time = task_module.datetime(2026, 12, 20, tzinfo=task_module.timezone.utc)

    class FakeDB:
        def close(self):
            pass

    class FakeProvider:
        def fetch(self, **kwargs):
            provider_calls.append(kwargs)
            if len(provider_calls) == 1:
                return [
                    {"native_id": "NVD-1"},
                    {"native_id": "NVD-2"},
                ]
            return []

        def close(self):
            provider_closed.append(True)

    monkeypatch.setitem(
        task_module.PROVIDERS,
        "nvd",
        ("NVD", FakeProvider),
    )

    monkeypatch.setattr(
        task_module,
        "SessionLocal",
        FakeDB,
    )
    monkeypatch.setattr(
        task_module,
        "_get_provider_last_synced_at",
        lambda provider_name: None,
    )
    monkeypatch.setattr(task_module, "utcnow", lambda: current_time)

    monkeypatch.setattr(
        task_module,
        "update_job",
        lambda job_id, **kwargs: updates.append(kwargs),
    )

    monkeypatch.setattr(
        task_module,
        "persist_advisories",
        lambda db, name, records: {
            "total": 2,
            "inserted": 2,
            "updated": 0,
            "failed": 0,
        },
    )

    result = task_module._run_provider_sync(
        "nvd",
        "test-job-123",
    )

    assert result["status"] == "success"
    assert result["processed_records"] == 2
    assert result["failed_records"] == 0
    assert len(provider_calls) == 4
    assert all(
        set(call) == {"last_mod_start_date", "last_mod_end_date"}
        for call in provider_calls
    )

    assert updates[0]["status"] == "running"
    assert updates[-1]["status"] == "success"
    assert updates[-1]["processed_records"] == 2
    assert updates[-1]["failed_records"] == 0

    assert provider_closed == [True]


def test_provider_sync_reports_partial_success(
    monkeypatch,
):
    provider_calls = []
    updates = []
    current_time = task_module.datetime(2026, 12, 20, tzinfo=task_module.timezone.utc)

    class FakeDB:
        def close(self):
            pass

    class FakeProvider:
        def fetch(self, **kwargs):
            provider_calls.append(kwargs)
            if len(provider_calls) == 1:
                return [
                    {"native_id": "NVD-1"},
                    {"native_id": "NVD-2"},
                    {"native_id": "NVD-3"},
                ]
            return []

        def close(self):
            pass

    monkeypatch.setitem(
        task_module.PROVIDERS,
        "nvd",
        ("NVD", FakeProvider),
    )

    monkeypatch.setattr(
        task_module,
        "SessionLocal",
        FakeDB,
    )
    monkeypatch.setattr(
        task_module,
        "_get_provider_last_synced_at",
        lambda provider_name: None,
    )
    monkeypatch.setattr(task_module, "utcnow", lambda: current_time)

    monkeypatch.setattr(
        task_module,
        "update_job",
        lambda job_id, **kwargs: updates.append(kwargs),
    )

    monkeypatch.setattr(
        task_module,
        "persist_advisories",
        lambda db, name, records: {
            "total": 2,
            "inserted": 2,
            "updated": 0,
        },
    )

    result = task_module._run_provider_sync(
        "nvd",
        "test-job-456",
    )

    assert result["status"] == "partial_success"
    assert result["processed_records"] == 2
    assert result["failed_records"] == 1
    assert len(provider_calls) == 4

    assert updates[-1]["status"] == "partial_success"
    assert updates[-1]["error_summary"] == (
        "1 records could not be persisted."
    )
