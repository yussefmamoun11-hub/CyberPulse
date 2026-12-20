
import logging
from datetime import datetime, timedelta, timezone

from celery.exceptions import SoftTimeLimitExceeded
from celery.signals import task_failure
from sqlalchemy.exc import DBAPIError, OperationalError

from app.core.config import settings
from app.database.session import SessionLocal
from app.models.vulnerabilities_and_findings import (
    BackgroundJob,
    ProviderAdvisory,
    ThreatIntelligenceSource,
    Vulnerability,
)
from app.services.threat_intelligence.errors import (
    ProviderHTTPError,
    ProviderRateLimitError,
    ProviderTimeoutError,
)
from app.services.threat_intelligence.normalizer import (
    normalize_references,
    normalize_severity,
)
from app.services.threat_intelligence.providers import (
    NVDProvider,
    CISAKEVProvider,
    OSVProvider,
    GitHubAdvisoriesProvider,
)
from app.services.threat_intelligence.repository import persist_advisories
from app.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)

_UNSET = object()

PROVIDERS = {
    "nvd": ("NVD", NVDProvider),
    "cisa_kev": ("CISA KEV", CISAKEVProvider),
    "osv": ("OSV", OSVProvider),
    "github_advisories": (
        "GitHub Security Advisories",
        GitHubAdvisoriesProvider,
    ),
}


def utcnow():
    return datetime.now(timezone.utc)


def safe_error_summary(exc):
    """Return an error description without exposing exception details."""
    if isinstance(exc, ProviderTimeoutError):
        return "Provider request timed out."

    if isinstance(exc, ProviderRateLimitError):
        return "Provider rate limit reached."

    if isinstance(exc, ProviderHTTPError):
        code = exc.status_code
        if code:
            return f"Provider returned HTTP {code}."
        return "Provider HTTP request failed."

    if isinstance(exc, SoftTimeLimitExceeded):
        return "Background task exceeded its time limit."

    if isinstance(exc, DBAPIError):
        return "Database operation failed."

    return f"Background task failed ({type(exc).__name__})."


def update_job(
    job_id,
    *,
    status=None,
    start_time=None,
    end_time=None,
    clear_end_time=False,
    processed_records=None,
    failed_records=None,
    error_summary=_UNSET,
):
    db = SessionLocal()

    try:
        job = (
            db.query(BackgroundJob)
            .filter(BackgroundJob.id == job_id)
            .first()
        )

        if job is None:
            logger.error("Background job record not found: %s", job_id)
            return

        if status is not None:
            job.status = status

        # Preserve the first start time across retries.
        if start_time is not None and job.start_time is None:
            job.start_time = start_time

        if clear_end_time:
            job.end_time = None
        elif end_time is not None:
            job.end_time = end_time

        if processed_records is not None:
            job.processed_records = processed_records

        if failed_records is not None:
            job.failed_records = failed_records

        if error_summary is not _UNSET:
            job.error_summary = error_summary

        db.commit()

    except Exception:
        db.rollback()
        logger.error("Unable to update background job %s", job_id)
        raise

    finally:
        db.close()


def _is_transient(exc):
    if isinstance(
        exc,
        (
            ProviderTimeoutError,
            ProviderRateLimitError,
            OperationalError,
        ),
    ):
        return True

    if isinstance(exc, ProviderHTTPError):
        return (
            exc.status_code is None
            or exc.status_code >= 500
            or exc.status_code == 429
        )

    if isinstance(exc, DBAPIError):
        return bool(exc.connection_invalidated)

    return False


def _retry_countdown(task):
    retries = task.request.retries + 1
    maximum = max(1, settings.CELERY_TASK_RETRY_BACKOFF_MAX_SECONDS)

    return min(2 ** retries, maximum)


def _get_provider_last_synced_at(provider_name):
    db = SessionLocal()

    try:
        source = (
            db.query(ThreatIntelligenceSource)
            .filter(ThreatIntelligenceSource.name == provider_name)
            .first()
        )
        return source.last_synced_at if source is not None else None
    finally:
        db.close()


def _format_nvd_timestamp(value):
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    else:
        value = value.astimezone(timezone.utc)

    return value.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _nvd_sync_windows(start, end, max_window_days=120):
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    else:
        start = start.astimezone(timezone.utc)

    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    else:
        end = end.astimezone(timezone.utc)

    if end <= start:
        return []

    windows = []
    cursor = start
    maximum = timedelta(days=max_window_days)

    while cursor < end:
        window_end = min(cursor + maximum, end)
        windows.append((cursor, window_end))
        cursor = window_end

    return windows


def _fetch_nvd_records(provider):
    last_synced_at = _get_provider_last_synced_at("NVD")

    # First run: perform the provider's paginated full catalog fetch.
    if last_synced_at is None:
        # Initial backfill is deliberately bounded to the last 365 days.
        # NVD API 2.0 is already ordered; do not send the legacy sortBy parameter.
        end = utcnow()
        start = end - timedelta(days=365)
        records = []
        for window_start, window_end in _nvd_sync_windows(start, end):
            records.extend(
                provider.fetch(
                    last_mod_start_date=_format_nvd_timestamp(window_start),
                    last_mod_end_date=_format_nvd_timestamp(window_end),
                )
            )
        return records
    end = utcnow()
    if last_synced_at.tzinfo is None:
        last_synced_at = last_synced_at.replace(tzinfo=timezone.utc)

    # Small overlap makes boundary timestamps resilient to provider/API
    # precision and clock skew. Persistence is idempotent by (source, ID).
    start = last_synced_at - timedelta(minutes=5)
    if start >= end:
        start = end - timedelta(minutes=5)

    records = []
    for window_start, window_end in _nvd_sync_windows(start, end):
        records.extend(
            provider.fetch(
                last_mod_start_date=_format_nvd_timestamp(window_start),
                last_mod_end_date=_format_nvd_timestamp(window_end),
            )
        )

    return records


def _fetch_records(provider_key, provider, osv_queries=None):
    if provider_key == "osv":
        if not osv_queries:
            raise ValueError(
                "OSV synchronization requires package queries."
            )

        results = provider.query_batch(osv_queries)
        records = []

        for result in results or []:
            if isinstance(result, list):
                records.extend(
                    item for item in result if isinstance(item, dict)
                )
            elif isinstance(result, dict) and result.get("native_id"):
                records.append(result)

        return records

    if provider_key == "nvd":
        return _fetch_nvd_records(provider)

    return provider.fetch()


def _run_provider_sync(provider_key, job_id, osv_queries=None):
    provider_name, provider_class = PROVIDERS[provider_key]
    provider = None
    db = None

    update_job(
        job_id,
        status="running",
        start_time=utcnow(),
        clear_end_time=True,
        error_summary=None,
    )

    try:
        provider = provider_class()

        records = _fetch_records(
            provider_key,
            provider,
            osv_queries=osv_queries,
        )

        records = records or []

        db = SessionLocal()

        stats = persist_advisories(
            db,
            provider_name,
            records,
        )

        processed = int(stats.get("total", len(records)))
        failed = int(stats.get("failed", max(0, len(records) - processed)))

        final_status = "partial_success" if failed else "success"

        update_job(
            job_id,
            status=final_status,
            end_time=utcnow(),
            processed_records=processed,
            failed_records=failed,
            error_summary=(
                f"{failed} records could not be persisted."
                if failed
                else None
            ),
        )

        return {
            "job_id": job_id,
            "provider": provider_name,
            "status": final_status,
            "processed_records": processed,
            "failed_records": failed,
        }

    finally:
        if db is not None:
            db.close()

        if provider is not None:
            try:
                provider.close()
            except Exception:
                logger.warning(
                    "Provider cleanup failed for %s",
                    provider_name,
                )


def _execute_provider_task(
    task,
    provider_key,
    job_id,
    osv_queries=None,
):
    try:
        return _run_provider_sync(
            provider_key,
            job_id,
            osv_queries=osv_queries,
        )

    except SoftTimeLimitExceeded as exc:
        message = safe_error_summary(exc)

        if task.request.retries < settings.CELERY_TASK_MAX_RETRIES:
            update_job(
                job_id,
                status="retrying",
                error_summary=message,
            )

            raise task.retry(
                exc=exc,
                countdown=_retry_countdown(task),
                max_retries=settings.CELERY_TASK_MAX_RETRIES,
            )

        update_job(
            job_id,
            status="failed",
            end_time=utcnow(),
            failed_records=1,
            error_summary=message,
        )
        raise

    except Exception as exc:
        message = safe_error_summary(exc)

        if (
            _is_transient(exc)
            and task.request.retries < settings.CELERY_TASK_MAX_RETRIES
        ):
            update_job(
                job_id,
                status="retrying",
                error_summary=message,
            )

            countdown = _retry_countdown(task)

            if isinstance(exc, ProviderRateLimitError):
                retry_after = getattr(exc, "retry_after", None)

                if retry_after:
                    countdown = min(
                        max(int(retry_after), countdown),
                        max(
                            1,
                            settings.CELERY_TASK_RETRY_BACKOFF_MAX_SECONDS,
                        ),
                    )

            raise task.retry(
                exc=exc,
                countdown=countdown,
                max_retries=settings.CELERY_TASK_MAX_RETRIES,
            )

        update_job(
            job_id,
            status="failed",
            end_time=utcnow(),
            failed_records=1,
            error_summary=message,
        )

        logger.error(
            "Provider background job failed: provider=%s error_type=%s",
            provider_key,
            type(exc).__name__,
        )
        raise


@celery_app.task(
    bind=True,
    name="threat_intelligence.sync_nvd",
    soft_time_limit=settings.NVD_TASK_SOFT_TIME_LIMIT_SECONDS,
    time_limit=settings.NVD_TASK_TIME_LIMIT_SECONDS,
)
def sync_nvd(self, job_id):
    return _execute_provider_task(self, "nvd", job_id)


@celery_app.task(bind=True, name="threat_intelligence.sync_cisa_kev")
def sync_cisa_kev(self, job_id):
    return _execute_provider_task(self, "cisa_kev", job_id)


@celery_app.task(bind=True, name="threat_intelligence.sync_osv")
def sync_osv(self, job_id, osv_queries):
    return _execute_provider_task(
        self,
        "osv",
        job_id,
        osv_queries=osv_queries,
    )


@celery_app.task(bind=True, name="threat_intelligence.sync_github")
def sync_github_advisories(self, job_id):
    return _execute_provider_task(
        self,
        "github_advisories",
        job_id,
    )


def _run_maintenance(task, job_id, operation):
    db = SessionLocal()
    processed = 0
    failed = 0

    update_job(
        job_id,
        status="running",
        start_time=utcnow(),
        clear_end_time=True,
        error_summary=None,
    )

    try:
        advisories = (
            db.query(ProviderAdvisory)
            .yield_per(200)
        )

        for advisory in advisories:
            try:
                # Each record gets its own savepoint.
                # One bad record does not roll back successful records.
                with db.begin_nested():
                    operation(db, advisory)
                    db.flush()

                processed += 1

            except SoftTimeLimitExceeded:
                raise

            except Exception:
                failed += 1
                logger.warning(
                    "Maintenance operation failed for advisory ID %s",
                    advisory.id,
                )

        db.commit()

        final_status = "partial_success" if failed else "success"

        update_job(
            job_id,
            status=final_status,
            end_time=utcnow(),
            processed_records=processed,
            failed_records=failed,
            error_summary=(
                f"{failed} advisory records failed processing."
                if failed
                else None
            ),
        )

        return {
            "job_id": job_id,
            "status": final_status,
            "processed_records": processed,
            "failed_records": failed,
        }

    except SoftTimeLimitExceeded as exc:
        db.rollback()
        message = safe_error_summary(exc)

        if task.request.retries < settings.CELERY_TASK_MAX_RETRIES:
            update_job(
                job_id,
                status="retrying",
                processed_records=processed,
                failed_records=failed,
                error_summary=message,
            )

            raise task.retry(
                exc=exc,
                countdown=_retry_countdown(task),
                max_retries=settings.CELERY_TASK_MAX_RETRIES,
            )

        update_job(
            job_id,
            status="failed",
            end_time=utcnow(),
            processed_records=processed,
            failed_records=failed + 1,
            error_summary=message,
        )
        raise

    except Exception as exc:
        db.rollback()
        message = safe_error_summary(exc)

        if (
            _is_transient(exc)
            and task.request.retries < settings.CELERY_TASK_MAX_RETRIES
        ):
            update_job(
                job_id,
                status="retrying",
                processed_records=processed,
                failed_records=failed,
                error_summary=message,
            )

            raise task.retry(
                exc=exc,
                countdown=_retry_countdown(task),
                max_retries=settings.CELERY_TASK_MAX_RETRIES,
            )

        update_job(
            job_id,
            status="failed",
            end_time=utcnow(),
            processed_records=processed,
            failed_records=failed + 1,
            error_summary=message,
        )

        logger.error(
            "Maintenance background job failed: error_type=%s",
            type(exc).__name__,
        )
        raise

    finally:
        db.close()


def _normalize_one(db, advisory):
    normalized_severity = normalize_severity(advisory.severity)

    # Preserve the original value if it is not recognized.
    if normalized_severity is not None:
        advisory.severity = normalized_severity

    advisory.aliases = list(
        dict.fromkeys(advisory.aliases or [])
    )

    advisory.references = normalize_references(
        advisory.references
    )

    if not isinstance(advisory.affected_ranges, list):
        advisory.affected_ranges = []


@celery_app.task(bind=True, name="threat_intelligence.normalize")
def normalize_advisories(self, job_id):
    return _run_maintenance(
        self,
        job_id,
        _normalize_one,
    )


def _deduplicate_one(db, advisory):
    if not advisory.cve_id:
        return

    cve_id = advisory.cve_id.strip().upper()

    if not cve_id:
        return

    canonical = (
        db.query(Vulnerability)
        .filter(Vulnerability.cve_id == cve_id)
        .first()
    )

    if canonical is None:
        return

    advisory.cve_id = cve_id
    advisory.vulnerability_id = canonical.id

    aliases = list(advisory.aliases or [])

    if cve_id not in aliases:
        aliases.append(cve_id)

    advisory.aliases = list(dict.fromkeys(aliases))


@celery_app.task(bind=True, name="threat_intelligence.deduplicate")
def deduplicate_advisories(self, job_id):
    return _run_maintenance(
        self,
        job_id,
        _deduplicate_one,
    )


@task_failure.connect
def mark_failed_worker_job(
    sender=None,
    task_id=None,
    exception=None,
    args=None,
    kwargs=None,
    traceback=None,
    einfo=None,
    **extra,
):
    """Record failures reported by Celery, including worker-loss failures."""
    if not task_id:
        return

    try:
        update_job(
            task_id,
            status="failed",
            end_time=utcnow(),
            error_summary=(
                safe_error_summary(exception)
                if exception is not None
                else "Background worker failed unexpectedly."
            ),
        )
    except Exception:
        logger.error(
            "Could not record Celery failure for job %s",
            task_id,
        )
