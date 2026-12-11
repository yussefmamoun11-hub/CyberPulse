from datetime import date, datetime, timezone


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
    if not value:
        return None

    severity = str(value).strip().lower()

    mapping = {
        "none": "low",
        "low": "low",
        "medium": "medium",
        "moderate": "medium",
        "high": "high",
        "critical": "critical",
    }

    return mapping.get(severity)


def normalize_references(items):
    references = []

    for item in items or []:
        if isinstance(item, str):
            url = item
        elif isinstance(item, dict):
            url = item.get("url")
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
    return {
        "source_name": source_name,
        "native_id": str(native_id),
        "cve_id": cve_id,
        "title": title,
        "summary": summary,
        "severity": normalize_severity(severity),
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "package_ecosystem": package_ecosystem,
        "package_name": package_name,
        "affected_ranges": affected_ranges or [],
        "aliases": list(dict.fromkeys(aliases or [])),
        "references": normalize_references(references),
        "provider_data": provider_data,
        "known_exploited": known_exploited,
        "date_added": parse_date(date_added),
        "due_date": parse_date(due_date),
        "published_at": parse_datetime(published_at),
        "modified_at": parse_datetime(modified_at),
    }