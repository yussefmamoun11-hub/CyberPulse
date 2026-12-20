import json
import sys
import time
import uuid
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from app.core.config import settings
from app.database.session import SessionLocal
from app.models.vulnerabilities_and_findings import (
    BackgroundJob,
    ProviderAdvisory,
    ThreatIntelligenceSource,
)
from app.services.threat_intelligence.providers.nvd import NVDProvider
from app.services.threat_intelligence.repository import persist_advisories

BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
BATCH_SIZE = 100
REQUEST_DELAY = 6.2
TIMEOUT = 60
MAX_RETRIES = 5

last_request = 0.0
request_count = 0


def utcnow():
    return datetime.now(timezone.utc)


def update_job(job_id, **values):
    db = SessionLocal()
    try:
        job = db.query(BackgroundJob).filter(
            BackgroundJob.id == job_id
        ).first()
        if job is None:
            raise RuntimeError("NVD enrichment job disappeared.")

        for key, value in values.items():
            setattr(job, key, value)
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def get_kev_ids():
    db = SessionLocal()
    try:
        rows = (
            db.query(ProviderAdvisory.cve_id)
            .join(
                ThreatIntelligenceSource,
                ProviderAdvisory.source_id == ThreatIntelligenceSource.id,
            )
            .filter(
                ThreatIntelligenceSource.name == "CISA KEV",
                ProviderAdvisory.cve_id.isnot(None),
            )
            .distinct()
            .order_by(ProviderAdvisory.cve_id)
            .all()
        )
        return sorted({
            str(row[0]).strip().upper()
            for row in rows
            if row[0] and str(row[0]).strip().upper().startswith("CVE-")
        })
    finally:
        db.close()


def request_batch(cve_ids):
    global last_request, request_count

    params = urlencode({"cveIds": ",".join(cve_ids)})
    url = BASE_URL + "?" + params

    headers = {
        "Accept": "application/json",
        "User-Agent": "CyberPulse-Targeted-Enrichment/1.0",
    }

    api_key = getattr(settings, "NVD_API_KEY", None)
    if api_key:
        headers["apiKey"] = api_key

    for attempt in range(MAX_RETRIES):
        elapsed = time.monotonic() - last_request
        if last_request and elapsed < REQUEST_DELAY:
            time.sleep(REQUEST_DELAY - elapsed)

        request = Request(url, headers=headers)
        last_request = time.monotonic()
        request_count += 1

        try:
            with urlopen(request, timeout=TIMEOUT) as response:
                payload = json.loads(response.read())

            if not isinstance(payload.get("vulnerabilities"), list):
                raise RuntimeError("Unexpected NVD response format.")

            return payload["vulnerabilities"]

        except HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")

            if exc.code in (400, 404):
                if len(cve_ids) == 1:
                    return []
                midpoint = len(cve_ids) // 2
                return (
                    request_ids(cve_ids[:midpoint])
                    + request_ids(cve_ids[midpoint:])
                )

            if exc.code == 403 and "invalid" in body.lower() and "key" in body.lower():
                raise RuntimeError("NVD API key was rejected.") from exc

            if exc.code not in (403, 429, 500, 502, 503, 504):
                raise RuntimeError(
                    f"NVD returned HTTP {exc.code}."
                ) from exc

            retry_after = exc.headers.get("Retry-After")
            try:
                wait = max(REQUEST_DELAY, float(retry_after))
            except (TypeError, ValueError):
                wait = max(REQUEST_DELAY, 2 ** (attempt + 1))

            if attempt == MAX_RETRIES - 1:
                raise RuntimeError(
                    f"NVD request failed after retries (HTTP {exc.code})."
                ) from exc

            print(
                f"NVD temporary HTTP {exc.code}; retrying.",
                file=sys.stderr,
            )
            time.sleep(wait)

        except (URLError, TimeoutError) as exc:
            if attempt == MAX_RETRIES - 1:
                raise RuntimeError("NVD connection failed after retries.") from exc
            time.sleep(max(REQUEST_DELAY, 2 ** (attempt + 1)))

    return []


def request_ids(cve_ids):
    if not cve_ids:
        return []
    return request_batch(cve_ids)


def main():
    global request_count

    cve_ids = get_kev_ids()
    job_id = str(uuid.uuid4())
    now = utcnow()

    db = SessionLocal()
    try:
        job = BackgroundJob(
            id=job_id,
            provider="NVD",
            status="running",
            start_time=now,
            processed_records=0,
            failed_records=0,
        )
        db.add(job)
        db.commit()
    finally:
        db.close()

    provider = NVDProvider()
    totals = {
        "cve_ids_requested": len(cve_ids),
        "nvd_records_returned": 0,
        "records_inserted": 0,
        "records_updated": 0,
        "database_failures": 0,
        "cves_without_nvd_record": 0,
    }

    try:
        for offset in range(0, len(cve_ids), BATCH_SIZE):
            batch = cve_ids[offset:offset + BATCH_SIZE]
            raw_items = request_ids(batch)

            records = provider.parse_response({
                "vulnerabilities": raw_items
            })

            returned_ids = {
                item.get("cve_id")
                for item in records
                if item.get("cve_id")
            }

            totals["nvd_records_returned"] += len(records)
            totals["cves_without_nvd_record"] += (
                len(set(batch) - returned_ids)
            )

            if records:
                db = SessionLocal()
                try:
                    stats = persist_advisories(db, "NVD", records)
                finally:
                    db.close()

                totals["records_inserted"] += stats["inserted"]
                totals["records_updated"] += stats["updated"]
                totals["database_failures"] += stats["failed"]

            processed = (
                totals["records_inserted"] + totals["records_updated"]
            )

            update_job(
                job_id,
                processed_records=processed,
                failed_records=totals["database_failures"],
            )

            print(
                f"Batch {offset // BATCH_SIZE + 1}: "
                f"{len(returned_ids)}/{len(batch)} CVEs enriched; "
                f"{processed} persisted.",
                file=sys.stderr,
                flush=True,
            )

        failed = totals["database_failures"]
        update_job(
            job_id,
            status="partial_success" if failed else "success",
            end_time=utcnow(),
            processed_records=(
                totals["records_inserted"] + totals["records_updated"]
            ),
            failed_records=failed,
            error_summary=(
                f"{failed} NVD records failed database persistence."
                if failed else None
            ),
        )

        totals["job_id"] = job_id
        totals["api_requests"] = request_count
        totals["api_key_configured"] = bool(
            getattr(settings, "NVD_API_KEY", None)
        )
        totals["status"] = "partial_success" if failed else "success"

        print(json.dumps(totals, indent=2))

        if failed:
            raise RuntimeError("Some NVD records could not be persisted.")

    except Exception:
        update_job(
            job_id,
            status="failed",
            end_time=utcnow(),
            error_summary="Targeted NVD enrichment did not complete.",
        )
        raise

    finally:
        provider.close()


if __name__ == "__main__":
    main()
