from celery import Celery
from celery.schedules import schedule

from app.core.config import settings

celery_app = Celery(
    "cyberpulse",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=[
        "app.tasks.threat_intelligence",
        "app.tasks.proactive_monitoring",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=settings.CELERY_TASK_TIME_LIMIT_SECONDS,
    task_soft_time_limit=settings.CELERY_TASK_SOFT_TIME_LIMIT_SECONDS,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    broker_connection_retry_on_startup=True,
    beat_schedule={
        "proactive-monitoring-every-configured-interval": {
            "task": "proactive_monitoring.scan_assets",
            "schedule": schedule(
                run_every=settings.PROACTIVE_MONITORING_INTERVAL_HOURS * 3600
            ),
        },
    },
)
