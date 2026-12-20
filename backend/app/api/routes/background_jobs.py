
import uuid
import logging
import uuid
from datetime import datetime, timezone

logger = logging.getLogger(__name__)
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.identity_and_assets import User
from app.models.vulnerabilities_and_findings import BackgroundJob
from app.tasks.threat_intelligence import (
    deduplicate_advisories,
    normalize_advisories,
    sync_cisa_kev,
    sync_github_advisories,
    sync_nvd,
    sync_osv,
)

router = APIRouter(
    prefix="/api/v1/background-jobs",
    tags=["Background Jobs"],
)


class OSVSyncRequest(BaseModel):
    queries: list[dict] = Field(min_length=1)


def serialize_job(job):
    return {
        "job_id": job.id,
        "provider": job.provider,
        "status": job.status,
        "start_time": job.start_time,
        "end_time": job.end_time,
        "processed_records": job.processed_records,
        "failed_records": job.failed_records,
        "error_summary": job.error_summary,
        "created_at": job.created_at,
        "updated_at": job.updated_at,
    }


def create_job(db, provider, task, args):
    job_id = str(uuid.uuid4())

    job = BackgroundJob(
        id=job_id,
        provider=provider,
        status="queued",
        processed_records=0,
        failed_records=0,
    )

    db.add(job)
    db.commit()
    db.refresh(job)

    try:
        task.apply_async(
            args=[job_id, *args],
            task_id=job_id,
        )
    except Exception:
        logger.exception(
            "Failed to enqueue background job: provider=%s job_id=%s",
            provider,
            job_id,
        )

        job.status = "failed"
        job.end_time = datetime.now(timezone.utc)
        job.error_summary = "Unable to enqueue background task."
        db.commit()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to enqueue background job.",
        )

    return serialize_job(job)


@router.post("/sync/nvd", status_code=status.HTTP_202_ACCEPTED)
def enqueue_nvd_sync(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return create_job(db, "NVD", sync_nvd, [])


@router.post("/sync/cisa-kev", status_code=status.HTTP_202_ACCEPTED)
def enqueue_cisa_sync(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return create_job(db, "CISA KEV", sync_cisa_kev, [])


@router.post("/sync/osv", status_code=status.HTTP_202_ACCEPTED)
def enqueue_osv_sync(
    request: OSVSyncRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return create_job(db, "OSV", sync_osv, [request.queries])


@router.post("/sync/github", status_code=status.HTTP_202_ACCEPTED)
def enqueue_github_sync(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return create_job(
        db,
        "GitHub Security Advisories",
        sync_github_advisories,
        [],
    )


@router.post("/normalize", status_code=status.HTTP_202_ACCEPTED)
def enqueue_normalization(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return create_job(
        db,
        "Data Normalization",
        normalize_advisories,
        [],
    )


@router.post("/deduplicate", status_code=status.HTTP_202_ACCEPTED)
def enqueue_deduplication(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return create_job(
        db,
        "Deduplication",
        deduplicate_advisories,
        [],
    )


@router.get("")
def list_background_jobs(
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    jobs = (
        db.query(BackgroundJob)
        .order_by(BackgroundJob.created_at.desc())
        .offset(max(skip, 0))
        .limit(min(max(limit, 1), 100))
        .all()
    )

    return [serialize_job(job) for job in jobs]


@router.get("/{job_id}")
def get_background_job(
    job_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    job = (
        db.query(BackgroundJob)
        .filter(BackgroundJob.id == job_id)
        .first()
    )

    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Background job not found.",
        )

    return serialize_job(job)
