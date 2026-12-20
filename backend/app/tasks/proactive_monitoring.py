
import uuid
from datetime import UTC, datetime

from sqlalchemy.exc import SQLAlchemyError

from app.database.session import SessionLocal
from app.models.vulnerabilities_and_findings import BackgroundJob
from app.services.proactive_monitoring import scan_assets
from app.tasks.celery_app import celery_app


def utcnow():
    return datetime.now(UTC)


@celery_app.task(
    bind=True,
    name="proactive_monitoring.scan_assets",
    acks_late=True,
    reject_on_worker_lost=True,
)
def run_proactive_monitoring(self):
    job_id = str(uuid.uuid4())
    db = SessionLocal()

    try:
        job = BackgroundJob(
            id=job_id,
            provider="Proactive Monitoring",
            status="running",
            start_time=utcnow(),
            processed_records=0,
            failed_records=0,
        )

        db.add(job)
        db.commit()

        stats = scan_assets(db)

        job = (
            db.query(BackgroundJob)
            .filter(BackgroundJob.id == job_id)
            .first()
        )

        job.status = "success"
        job.processed_records = stats["processed_records"]
        job.failed_records = 0
        job.end_time = utcnow()
        job.error_summary = None

        db.commit()
        return {"job_id": job_id, **stats}

    except Exception as exc:
        db.rollback()

        try:
            job = (
                db.query(BackgroundJob)
                .filter(BackgroundJob.id == job_id)
                .first()
            )

            if job is not None:
                job.status = "failed"
                job.end_time = utcnow()
                job.failed_records = 1
                job.error_summary = (
                    f"{type(exc).__name__}: {str(exc)[:500]}"
                )
                db.commit()

        except SQLAlchemyError:
            db.rollback()

        raise

    finally:
        db.close()
