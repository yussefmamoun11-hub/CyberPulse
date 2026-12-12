
from datetime import datetime, timezone

from sqlalchemy.exc import DBAPIError, OperationalError

from app.models import (
    ProviderAdvisory,
    ThreatIntelligenceSource,
    Vulnerability,
)


PROVIDER_INFO = {
    "NVD": {
        "source_type": "nvd",
        "base_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    },
    "CISA KEV": {
        "source_type": "cisa_kev",
        "base_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    },
    "OSV": {
        "source_type": "osv",
        "base_url": "https://api.osv.dev/v1",
    },
    "GitHub Security Advisories": {
        "source_type": "github_advisories",
        "base_url": "https://api.github.com/advisories",
    },
}


def utcnow():
    return datetime.now(timezone.utc)


def get_or_create_source(db, source_name):
    info = PROVIDER_INFO.get(
        source_name,
        {
            "source_type": source_name.lower().replace(" ", "_"),
            "base_url": "",
        },
    )

    source = (
        db.query(ThreatIntelligenceSource)
        .filter(ThreatIntelligenceSource.name == source_name)
        .first()
    )

    if source is None:
        source = ThreatIntelligenceSource(
            name=source_name,
            source_type=info["source_type"],
            base_url=info["base_url"],
        )
        db.add(source)
        db.flush()

    return source


def _merge_references(existing, incoming):
    result = list(existing or [])

    for item in incoming or []:
        if item and item not in result:
            result.append(item)

    return result


def _upsert_unified_vulnerability(db, source, advisory):
    cve_id = advisory.get("cve_id")

    if not cve_id:
        return None

    vulnerability = (
        db.query(Vulnerability)
        .filter(Vulnerability.cve_id == cve_id)
        .first()
    )

    if vulnerability is None:
        vulnerability = Vulnerability(
            cve_id=cve_id,
            title=advisory.get("title") or cve_id,
            description=(
                advisory.get("summary")
                or advisory.get("title")
                or cve_id
            ),
            severity=advisory.get("severity") or "unknown",
            cvss_score=advisory.get("cvss_score"),
            cvss_vector=advisory.get("cvss_vector"),
            affected_cpes=advisory.get("affected_cpes") or [],
            references=advisory.get("references") or [],
            source_id=source.id,
            published_at=advisory.get("published_at"),
        )
        db.add(vulnerability)
        db.flush()
        return vulnerability

    if not vulnerability.title and advisory.get("title"):
        vulnerability.title = advisory["title"]

    if not vulnerability.description:
        vulnerability.description = (
            advisory.get("summary")
            or advisory.get("title")
            or cve_id
        )

    if (
        (not vulnerability.severity or vulnerability.severity == "unknown")
        and advisory.get("severity")
    ):
        vulnerability.severity = advisory["severity"]

    if (
        vulnerability.cvss_score is None
        and advisory.get("cvss_score") is not None
    ):
        vulnerability.cvss_score = advisory["cvss_score"]

    if not vulnerability.cvss_vector and advisory.get("cvss_vector"):
        vulnerability.cvss_vector = advisory["cvss_vector"]

    if not vulnerability.published_at and advisory.get("published_at"):
        vulnerability.published_at = advisory["published_at"]

    vulnerability.affected_cpes = _merge_references(
        vulnerability.affected_cpes,
        advisory.get("affected_cpes"),
    )
    vulnerability.references = _merge_references(
        vulnerability.references,
        advisory.get("references"),
    )

    return vulnerability


def persist_advisories(db, source_name, advisories):
    inserted = 0
    updated = 0
    failed = 0

    try:
        source = get_or_create_source(db, source_name)

        for advisory in advisories:
            try:
                with db.begin_nested():
                    native_id = advisory.get("native_id")

                    if not native_id:
                        raise ValueError(
                            "Advisory is missing native_id."
                        )

                    vulnerability = _upsert_unified_vulnerability(
                        db,
                        source,
                        advisory,
                    )

                    record = (
                        db.query(ProviderAdvisory)
                        .filter(
                            ProviderAdvisory.source_id == source.id,
                            ProviderAdvisory.native_id == str(native_id),
                        )
                        .first()
                    )

                    values = {
                        "cve_id": advisory.get("cve_id"),
                        "vulnerability_id": (
                            vulnerability.id if vulnerability else None
                        ),
                        "title": advisory.get("title"),
                        "summary": advisory.get("summary"),
                        "severity": advisory.get("severity"),
                        "cvss_score": advisory.get("cvss_score"),
                        "cvss_vector": advisory.get("cvss_vector"),
                        "package_ecosystem": advisory.get(
                            "package_ecosystem"
                        ),
                        "package_name": advisory.get("package_name"),
                        "affected_ranges": (
                            advisory.get("affected_ranges") or []
                        ),
                        "aliases": advisory.get("aliases") or [],
                        "references": advisory.get("references") or [],
                        "provider_data": advisory.get("provider_data"),
                        "known_exploited": advisory.get("known_exploited"),
                        "date_added": advisory.get("date_added"),
                        "due_date": advisory.get("due_date"),
                        "published_at": advisory.get("published_at"),
                        "modified_at": advisory.get("modified_at"),
                        "retrieved_at": utcnow(),
                    }

                    if record is None:
                        record = ProviderAdvisory(
                            source_id=source.id,
                            native_id=str(native_id),
                            **values,
                        )
                        db.add(record)
                        db.flush()
                        inserted += 1
                    else:
                        for field, value in values.items():
                            if value is not None:
                                setattr(record, field, value)

                        db.flush()
                        updated += 1

            except OperationalError:
                raise

            except DBAPIError as exc:
                if exc.connection_invalidated:
                    raise
                failed += 1

            except Exception:
                failed += 1

        # Advance the provider checkpoint only after every fetched record
        # has been persisted. A partial run must be retried from the previous
        # checkpoint so failed records are not silently skipped.
        if failed == 0:
            source.last_synced_at = utcnow()

        db.commit()

        return {
            "source": source_name,
            "inserted": inserted,
            "updated": updated,
            "failed": failed,
            "total": inserted + updated,
        }

    except Exception:
        db.rollback()
        raise
