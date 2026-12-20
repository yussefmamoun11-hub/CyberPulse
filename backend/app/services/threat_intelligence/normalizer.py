from datetime import date, datetime, timezone
import math
import re

from app.services.threat_intelligence.errors import ProviderInvalidResponse

SUPPORTED_SOURCES = {
    "NVD",
    "CISA KEV",
    "OSV",
    "GitHub Security Advisories",
}
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def parse_datetime(value):
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except (TypeError, ValueError):
        return None


def parse_date(value):
    if not value:
        return None
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    try:
        return date.fromisoformat(str(value)[:10])
    except (TypeError, ValueError):
        return None


def normalize_severity(value):
    if value is None or not str(value).strip():
        return None
    severity = str(value).strip().lower()
    mapping = {
        "none": "low",
        "low": "low",
        "medium": "medium",
        "moderate": "medium",
        "high": "high",
        "critical": "critical",
        "unknown": None,
        "unspecified": None,
    }
    return mapping.get(severity)


def normalize_references(items):
    references = []
    for item in items or []:
        if isinstance(item, str):
            url = item.strip()
        elif isinstance(item, dict):
            url = item.get("url")
            url = url.strip() if isinstance(url, str) else ""
        else:
            continue
        if url and url not in references:
            references.append(url)
    return references


def normalize_advisory(
    *,
    source_name,
    native_id,
    cve_id=None,
    title=None,
    summary=None,
    severity=None,
    cvss_score=None,
    cvss_vector=None,
    package_ecosystem=None,
    package_name=None,
    affected_ranges=None,
    aliases=None,
    references=None,
    provider_data=None,
    known_exploited=None,
    date_added=None,
    due_date=None,
    published_at=None,
    modified_at=None,
):
    if source_name not in SUPPORTED_SOURCES:
        raise ProviderInvalidResponse("Advisory source identity is not recognized")

    normalized_native_id = str(native_id or "").strip()
    if not normalized_native_id or len(normalized_native_id) > 255:
        raise ProviderInvalidResponse("Advisory native_id is missing or invalid")

    normalized_cve_id = None
    if cve_id is not None:
        normalized_cve_id = str(cve_id).strip().upper()
        if not CVE_PATTERN.fullmatch(normalized_cve_id):
            raise ProviderInvalidResponse("Advisory CVE identifier is malformed")

    normalized_severity = normalize_severity(severity)
    raw_severity = str(severity).strip().lower() if severity is not None else ""
    if raw_severity and raw_severity not in {
        "none", "low", "medium", "moderate", "high", "critical", "unknown", "unspecified"
    }:
        raise ProviderInvalidResponse("Advisory severity is not a supported value")

    normalized_cvss_score = cvss_score
    if cvss_score is not None:
        try:
            normalized_cvss_score = float(cvss_score)
        except (TypeError, ValueError) as exc:
            raise ProviderInvalidResponse("CVSS score must be numeric") from exc
        if not math.isfinite(normalized_cvss_score) or not 0.0 <= normalized_cvss_score <= 10.0:
            raise ProviderInvalidResponse("CVSS score must be between 0.0 and 10.0")

    normalized_aliases = []
    if aliases is not None:
        if not isinstance(aliases, (list, tuple, set)):
            raise ProviderInvalidResponse("Advisory aliases must be a list")
        for alias in aliases:
            if not isinstance(alias, str) or not alias.strip():
                raise ProviderInvalidResponse("Advisory aliases must contain non-empty strings")
            clean_alias = alias.strip()
            if clean_alias not in normalized_aliases:
                normalized_aliases.append(clean_alias)

    if provider_data is not None and not isinstance(provider_data, dict):
        raise ProviderInvalidResponse("Provider payload must be an object")

    return {
        "source_name": source_name,
        "native_id": normalized_native_id,
        "cve_id": normalized_cve_id,
        "title": title,
        "summary": summary,
        "severity": normalized_severity,
        "cvss_score": normalized_cvss_score,
        "cvss_vector": cvss_vector,
        "package_ecosystem": package_ecosystem,
        "package_name": package_name,
        "affected_ranges": affected_ranges or [],
        "aliases": normalized_aliases,
        "references": normalize_references(references),
        "provider_data": provider_data,
        "known_exploited": known_exploited,
        "date_added": parse_date(date_added),
        "due_date": parse_date(due_date),
        "published_at": parse_datetime(published_at),
        "modified_at": parse_datetime(modified_at),
    }
