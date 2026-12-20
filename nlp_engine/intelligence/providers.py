from __future__ import annotations

import os
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from nlp_engine.intelligence.schemas import (
    IntelligenceEvidence,
    IntelligenceLookupRequest,
)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
GITHUB_ADVISORIES_URL = "https://api.github.com/advisories"

_kev_cache: tuple[float, dict[str, dict[str, Any]]] | None = None


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _client() -> httpx.Client:
    try:
        timeout = max(2.0, min(float(os.getenv("CYBERPULSE_INTEL_TIMEOUT_SECONDS", "8")), 20.0))
    except ValueError:
        timeout = 8.0
    headers = {"User-Agent": "CyberPulse-NLP/Day3", "Accept": "application/json"}
    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    nvd_key = os.getenv("NVD_API_KEY")
    if nvd_key:
        headers["apiKey"] = nvd_key
    return httpx.Client(timeout=timeout, follow_redirects=True, headers=headers)


def _get_json(url: str, *, params: dict[str, Any] | None = None) -> Any:
    with _client() as client:
        response = client.get(url, params=params)
        response.raise_for_status()
        return response.json()


def _post_json(url: str, payload: dict[str, Any]) -> Any:
    with _client() as client:
        response = client.post(url, json=payload)
        response.raise_for_status()
        return response.json()


def _description(items: Any) -> str:
    if not isinstance(items, list):
        return ""
    for item in items:
        if isinstance(item, dict) and item.get("lang") == "en":
            return str(item.get("value", ""))[:4000]
    return ""


def _cpe_matches(node: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if isinstance(node, list):
        for item in node:
            found.extend(_cpe_matches(item))
    elif isinstance(node, dict):
        for key in ("cpeMatch", "cpe_match"):
            values = node.get(key, [])
            if isinstance(values, list):
                found.extend(x for x in values if isinstance(x, dict))
        for key in ("nodes", "children", "configurations"):
            if key in node:
                found.extend(_cpe_matches(node[key]))
    return found


def nvd_records(payload: dict[str, Any], retrieved_at: str | None = None) -> list[IntelligenceEvidence]:
    retrieved = retrieved_at or utc_now()
    output = []
    for item in payload.get("vulnerabilities", []) if isinstance(payload, dict) else []:
        cve = item.get("cve", {}) if isinstance(item, dict) else {}
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id", ""))
        if not cve_id:
            continue
        metrics = cve.get("metrics", {}) or {}
        severity = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            values = metrics.get(key) or []
            if values:
                cvss = values[0].get("cvssData", {})
                severity = cvss.get("baseSeverity") or values[0].get("baseSeverity")
                break
        descriptions = _description(cve.get("descriptions"))
        refs = [x.get("url") for x in cve.get("references", []) if isinstance(x, dict) and x.get("url")]
        cpes = _cpe_matches(cve.get("configurations", []))
        output.append(IntelligenceEvidence(
            source="NVD", identifier=cve_id, title=cve_id, summary=descriptions,
            severity=severity, url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            published_at=cve.get("published"), updated_at=cve.get("lastModified"),
            retrieved_at=retrieved, aliases=[cve_id],
            details={"reference_urls": refs[:30], "cpe_match_criteria": cpes[:100],
                     "nvd_vuln_status": cve.get("vulnStatus")}
        ))
    return output


def kev_records(feed: dict[str, Any], cve_ids: set[str], retrieved_at: str | None = None) -> list[IntelligenceEvidence]:
    retrieved = retrieved_at or utc_now()
    output = []
    for item in feed.get("vulnerabilities", []) if isinstance(feed, dict) else []:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cveID", "")).upper()
        if cve_id not in cve_ids:
            continue
        ransomware = item.get("knownRansomwareCampaignUse")
        output.append(IntelligenceEvidence(
            source="CISA_KEV", identifier=cve_id,
            title=str(item.get("vulnerabilityName") or cve_id),
            summary=str(item.get("shortDescription") or ""),
            url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            published_at=str(item.get("dateAdded") or "") or None,
            retrieved_at=retrieved,
            exploited_in_wild=True,
            required_action=str(item.get("requiredAction") or "") or None,
            aliases=[cve_id],
            details={"vendor_project": item.get("vendorProject"), "product": item.get("product"),
                     "due_date": item.get("dueDate"), "known_ransomware_campaign_use": ransomware,
                     "catalog_version": feed.get("catalogVersion"), "date_released": feed.get("dateReleased")}
        ))
    return output


def osv_records(payload: dict[str, Any], request: IntelligenceLookupRequest, retrieved_at: str | None = None, *, exact_package_query: bool = False) -> list[IntelligenceEvidence]:
    retrieved = retrieved_at or utc_now()
    output = []
    wanted = {x.upper() for x in request.cve_ids}
    for vuln in payload.get("vulns", []) if isinstance(payload, dict) else []:
        if not isinstance(vuln, dict):
            continue
        aliases = [str(x).upper() for x in vuln.get("aliases", []) if isinstance(x, str)]
        identifier = str(vuln.get("id", ""))
        all_ids = [identifier, *aliases]
        if wanted and not wanted.intersection(x.upper() for x in all_ids):
            continue
        fixed_versions: list[str] = []
        affected_summaries: list[dict[str, Any]] = []
        for affected in vuln.get("affected", []) or []:
            if not isinstance(affected, dict):
                continue
            package = affected.get("package", {}) or {}
            if request.product_name and str(package.get("name", "")).casefold() != request.product_name.casefold():
                continue
            if request.ecosystem and str(package.get("ecosystem", "")).casefold() != request.ecosystem.casefold():
                continue
            for version in affected.get("versions", []) or []:
                if isinstance(version, str):
                    affected_summaries.append({"version": version})
            for version_range in affected.get("ranges", []) or []:
                events = version_range.get("events", []) if isinstance(version_range, dict) else []
                for event in events:
                    if isinstance(event, dict) and event.get("fixed"):
                        fixed_versions.append(str(event["fixed"]))
                affected_summaries.append({"type": version_range.get("type"), "events": events})
        affected_packages = [a.get("package", {}) for a in vuln.get("affected", []) if isinstance(a, dict) and isinstance(a.get("package", {}), dict)]
        primary_package = next((p for p in affected_packages
                                if request.product_name and request.ecosystem
                                and str(p.get("name", "")).casefold() == request.product_name.casefold()
                                and str(p.get("ecosystem", "")).casefold() == request.ecosystem.casefold()),
                               affected_packages[0] if affected_packages else {})
        matching_rules = []
        if (
            exact_package_query
            and request.product_name
            and request.version
            and request.ecosystem
            and primary_package
            and str(primary_package.get("name", "")).casefold() == request.product_name.casefold()
            and str(primary_package.get("ecosystem", "")).casefold() == request.ecosystem.casefold()
            and scheme_for_ecosystem(request.ecosystem) != "unsupported"
        ):
            scheme = scheme_for_ecosystem(request.ecosystem)
            for target_id in all_ids:
                if wanted and target_id.upper() not in wanted:
                    continue
                matching_rules.append({
                    "vulnerability_id": target_id,
                    "product_name": request.product_name,
                    "vendor": request.vendor,
                    "ecosystem": request.ecosystem,
                    "version_scheme": scheme,
                    "version_exact": request.version,
                    "status": "affected",
                    "confidence": 0.97,
                    "evidence": f"OSV returned {target_id} for the exact package query {request.product_name}@{request.version} ({request.ecosystem}).",
                    "source_reference": "https://api.osv.dev/v1/query"
                })
        output.append(IntelligenceEvidence(
            source="OSV", identifier=identifier, title=str(vuln.get("summary") or identifier),
            summary=str(vuln.get("details") or vuln.get("summary") or "")[:4000],
            url=f"https://osv.dev/vulnerability/{identifier}", published_at=vuln.get("published"),
            updated_at=vuln.get("modified"), retrieved_at=retrieved,
            package_name=str(primary_package.get("name") or "") or None,
            ecosystem=str(primary_package.get("ecosystem") or "") or None,
            first_patched_version=(fixed_versions[0] if fixed_versions else None),
            aliases=aliases, details={"affected_ranges": affected_summaries,
                                     "fixed_versions": sorted(set(fixed_versions)),
                                     "matching_rules": matching_rules,
                                     "references": [r.get("url") for r in vuln.get("references", []) if isinstance(r, dict) and r.get("url")][:30]}
        ))
    return output


def github_records(items: Any, request: IntelligenceLookupRequest, *, exact_package_query: bool = False, retrieved_at: str | None = None) -> list[IntelligenceEvidence]:
    retrieved = retrieved_at or utc_now()
    if isinstance(items, dict):
        items = [items]
    output = []
    for advisory in items if isinstance(items, list) else []:
        if not isinstance(advisory, dict):
            continue
        ghsa = str(advisory.get("ghsa_id", ""))
        cve = str(advisory.get("cve_id", ""))
        identifier = cve or ghsa
        if not identifier:
            continue
        aliases = [str(x.get("value")) for x in advisory.get("identifiers", []) if isinstance(x, dict) and x.get("value")]
        packages = []
        rules = []
        fixed_versions = []
        matched_fixed_versions = []
        for affected in advisory.get("vulnerabilities", []) or []:
            package = affected.get("package", {}) if isinstance(affected, dict) else {}
            package_name = str(package.get("name", ""))
            ecosystem = str(package.get("ecosystem", ""))
            packages.append({"name": package_name, "ecosystem": ecosystem,
                             "vulnerable_version_range": affected.get("vulnerable_version_range"),
                             "first_patched_version": affected.get("first_patched_version")})
            fixed = affected.get("first_patched_version")
            if fixed:
                fixed_versions.append(str(fixed))
            exact_package_match = (request.product_name and package_name.casefold() == request.product_name.casefold()
                                   and (not request.ecosystem or ecosystem.casefold() == github_ecosystem(request.ecosystem).casefold()))
            if fixed and exact_package_match:
                matched_fixed_versions.append(str(fixed))
            exact_match = (exact_package_query and request.product_name and request.version and exact_package_match)
            if exact_match:
                for target_id in [identifier, *aliases]:
                    rules.append({
                        "vulnerability_id": target_id,
                        "product_name": request.product_name,
                        "vendor": request.vendor,
                        "ecosystem": request.ecosystem,
                        "version_scheme": scheme_for_ecosystem(request.ecosystem or ""),
                        "version_exact": request.version,
                        "status": "affected", "confidence": 0.97,
                        "evidence": f"GitHub Advisory API returned {ghsa or identifier} for package@version {request.product_name}@{request.version}.",
                        "source_reference": str(advisory.get("html_url") or advisory.get("url") or GITHUB_ADVISORIES_URL)
                    })
        output.append(IntelligenceEvidence(
            source="GITHUB_ADVISORY", identifier=identifier,
            title=str(advisory.get("summary") or identifier),
            summary=str(advisory.get("description") or advisory.get("summary") or "")[:4000],
            severity=advisory.get("severity"), url=str(advisory.get("html_url") or advisory.get("url") or GITHUB_ADVISORIES_URL),
            published_at=advisory.get("published_at"), updated_at=advisory.get("updated_at"),
            retrieved_at=retrieved, package_name=(packages[0]["name"] if packages else None),
            ecosystem=(packages[0]["ecosystem"] if packages else None),
            vulnerable_range=(packages[0]["vulnerable_version_range"] if packages else None),
            first_patched_version=(fixed_versions[0] if fixed_versions else None),
            aliases=list(dict.fromkeys([*aliases, *([ghsa] if ghsa else [])])),
            details={"packages": packages, "matching_rules": rules,
                     "references": advisory.get("references", [])[:30] if isinstance(advisory.get("references", []), list) else []}
        ))
    return output


def scheme_for_ecosystem(ecosystem: str) -> str:
    key = ecosystem.strip().casefold()
    if key in {"npm", "node", "node.js", "go", "golang", "maven", "cargo", "nuget", "rust", "semver"}:
        return "semver"
    if key in {"pypi", "pip", "python"}:
        return "pep440"
    # Unknown/native distro ordering is deliberately unsupported by this matcher.
    return "unsupported"


def github_ecosystem(ecosystem: str) -> str:
    mapping = {"pypi": "pip", "python": "pip", "cargo": "rust", "rubygems": "rubygems", "go": "go", "maven": "maven", "npm": "npm", "nuget": "nuget"}
    return mapping.get(ecosystem.casefold(), ecosystem.casefold())


def retrieve_intelligence(request: IntelligenceLookupRequest) -> tuple[list[IntelligenceEvidence], list[str], list[str]]:
    """Query providers independently; a failed source never fabricates a negative result."""
    global _kev_cache
    now = utc_now()
    records: list[IntelligenceEvidence] = []
    errors: list[str] = []
    checked: list[str] = []
    cves = {x.upper() for x in request.cve_ids}

    if cves:
        checked.append("NVD")
        for cve in sorted(cves):
            try:
                payload = _get_json(NVD_CVE_URL, params={"cveId": cve})
                records.extend(nvd_records(payload, now))
            except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError) as exc:
                errors.append(f"NVD {cve}: {type(exc).__name__}: {exc}")
        checked.append("CISA_KEV")
        try:
            current = time.time()
            if _kev_cache is None or current - _kev_cache[0] > 3600:
                feed = _get_json(CISA_KEV_URL)
                mapping = {str(x.get("cveID", "")).upper(): x for x in feed.get("vulnerabilities", []) if isinstance(x, dict)}
                _kev_cache = (current, {"catalogVersion": feed.get("catalogVersion"), "dateReleased": feed.get("dateReleased"), "vulnerabilities": list(mapping.values())})
            records.extend(kev_records(_kev_cache[1], cves, now))
        except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError) as exc:
            errors.append(f"CISA KEV: {type(exc).__name__}: {exc}")

    # OSV ID lookups provide advisory context. They do not prove that the
    # queried installed version is affected. A package/version POST query is
    # the only OSV path allowed to produce an exact-version applicability rule.
    osv_requested = bool(cves or request.advisory_ids or (request.product_name and request.version and request.ecosystem))
    if osv_requested:
        checked.append("OSV")
        for identifier in sorted(cves | {x.upper() for x in request.advisory_ids}):
            try:
                payload = _get_json(f"https://api.osv.dev/v1/vulns/{identifier}")
                records.extend(osv_records({"vulns": [payload]}, request, now, exact_package_query=False))
            except httpx.HTTPStatusError as exc:
                # A CVE may be an alias rather than the canonical OSV record ID.
                if exc.response.status_code != 404:
                    errors.append(f"OSV {identifier}: {type(exc).__name__}: {exc}")
            except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError) as exc:
                errors.append(f"OSV {identifier}: {type(exc).__name__}: {exc}")

        if request.product_name and request.version and request.ecosystem:
            try:
                osv_payload = _post_json(OSV_QUERY_URL, {
                    "package": {"name": request.product_name, "ecosystem": request.ecosystem},
                    "version": request.version,
                })
                # OSV /v1/query is package-and-version scoped; only its returned
                # vulnerability records may yield exact-version rules.
                records.extend(osv_records(osv_payload, request, now, exact_package_query=True))
            except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError) as exc:
                errors.append(f"OSV package/version query: {type(exc).__name__}: {exc}")

    if cves or request.advisory_ids or (request.product_name and request.ecosystem):
        checked.append("GITHUB_ADVISORY")
        # CVE/GHSA lookups supply advisory context, but do not prove the queried
        # installed package version is affected.
        for cve in sorted(cves):
            try:
                data = _get_json(GITHUB_ADVISORIES_URL, params={"cve_id": cve, "per_page": 100})
                records.extend(github_records(data, request, exact_package_query=False, retrieved_at=now))
            except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError) as exc:
                errors.append(f"GitHub Advisory {cve}: {type(exc).__name__}: {exc}")
        for advisory_id in request.advisory_ids:
            try:
                data = _get_json(f"{GITHUB_ADVISORIES_URL}/{advisory_id}")
                records.extend(github_records(data, request, exact_package_query=False, retrieved_at=now))
            except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError) as exc:
                errors.append(f"GitHub Advisory {advisory_id}: {type(exc).__name__}: {exc}")
        if request.product_name and request.ecosystem:
            try:
                package_query = f"{request.product_name}@{request.version}" if request.version else request.product_name
                data = _get_json(GITHUB_ADVISORIES_URL, params={"affects": package_query, "per_page": 100})
                # Only this package/version-scoped API response may create exact-version rules.
                records.extend(github_records(data, request, exact_package_query=bool(request.version), retrieved_at=now))
            except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError) as exc:
                errors.append(f"GitHub Advisory package query: {type(exc).__name__}: {exc}")

    # One source can return the same identifier more than once; preserve distinct source records.
    return records, checked, errors
