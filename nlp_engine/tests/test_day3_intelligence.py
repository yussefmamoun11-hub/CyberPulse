from nlp_engine.intelligence.providers import (
    github_records,
    kev_records,
    nvd_records,
    osv_records,
)
from nlp_engine.intelligence.schemas import IntelligenceLookupRequest
from nlp_engine.intelligence.service import _generated_rules
from nlp_engine.matching.engine import VulnerabilityApplicabilityMatcher
from nlp_engine.matching.schema import SoftwareComponent, VulnerabilityMatchInput


def request():
    return IntelligenceLookupRequest(product_name="demo-pkg", vendor="Demo", version="1.2.3", ecosystem="npm", cve_ids=["CVE-2026-0001"])


def test_osv_exact_package_version_yields_traceable_rule():
    payload = {"vulns": [{"id": "GHSA-abcd-1234-efgh", "aliases": ["CVE-2026-0001"],
        "summary": "Demo vulnerability", "affected": [{"package": {"name": "demo-pkg", "ecosystem": "npm"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.4"}]}]}]}]}
    records = osv_records(payload, request(), exact_package_query=True)
    rules = _generated_rules(records)
    assert records[0].source == "OSV"
    assert rules and rules[0].version_exact == "1.2.3"
    result = VulnerabilityApplicabilityMatcher(rules).evaluate(VulnerabilityMatchInput(
        components=[SoftwareComponent(product_name="demo-pkg", vendor="Demo", version="1.2.3", ecosystem="npm")],
        vulnerability_ids=["CVE-2026-0001"]))
    assert result[0].status == "affected"
    assert result[0].source_references == ["https://api.osv.dev/v1/query"]


def test_osv_does_not_create_rule_for_different_package():
    payload = {"vulns": [{"id": "GHSA-abcd-1234-efgh", "aliases": ["CVE-2026-0001"],
        "affected": [{"package": {"name": "other-pkg", "ecosystem": "npm"}}]}]}
    assert _generated_rules(osv_records(payload, request(), exact_package_query=True)) == []


def test_unsupported_ecosystem_never_creates_unsafe_rule():
    req = IntelligenceLookupRequest(product_name="openssh", version="9.0p1", ecosystem="Debian", cve_ids=["CVE-2026-0001"])
    payload = {"vulns": [{"id": "CVE-2026-0001", "affected": [{"package": {"name": "openssh", "ecosystem": "Debian"}}]}]}
    assert _generated_rules(osv_records(payload, req, exact_package_query=True)) == []


def test_github_exact_package_query_builds_matching_rule():
    payload = [{"ghsa_id": "GHSA-abcd-1234-efgh", "cve_id": "CVE-2026-0001",
        "summary": "Demo", "html_url": "https://github.com/advisories/GHSA-abcd-1234-efgh",
        "vulnerabilities": [{"package": {"name": "demo-pkg", "ecosystem": "npm"},
        "vulnerable_version_range": "< 1.2.4", "first_patched_version": "1.2.4"}]}]
    records = github_records(payload, request(), exact_package_query=True)
    rules = _generated_rules(records)
    assert rules and rules[0].version_exact == "1.2.3"
    assert records[0].first_patched_version == "1.2.4"


def test_cisa_kev_is_exploitation_context_not_applicability_rule():
    feed = {"catalogVersion": "2026.12.01", "vulnerabilities": [{
        "cveID": "CVE-2026-0001", "vendorProject": "Demo", "product": "demo-pkg",
        "vulnerabilityName": "Demo issue", "shortDescription": "Description",
        "requiredAction": "Apply the vendor update", "knownRansomwareCampaignUse": "Unknown"}]}
    records = kev_records(feed, {"CVE-2026-0001"})
    assert len(records) == 1 and records[0].exploited_in_wild is True
    assert records[0].required_action == "Apply the vendor update"
    assert "matching_rules" not in records[0].details


def test_nvd_records_preserve_cpe_evidence_but_do_not_infer_package_match():
    payload = {"vulnerabilities": [{"cve": {"id": "CVE-2026-0001", "descriptions": [{"lang": "en", "value": "Demo CVE"}],
        "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:demo:demo_pkg:*:*:*:*:*:*:*:*", "vulnerable": True}]}]}]}}]}
    records = nvd_records(payload)
    assert records[0].details["cpe_match_criteria"][0]["vulnerable"] is True
    assert "matching_rules" not in records[0].details


def test_runtime_lookup_calls_osv_for_exact_package_version(monkeypatch):
    from nlp_engine.intelligence import providers

    request_value = IntelligenceLookupRequest(
        product_name="demo-pkg", vendor="Demo", version="1.2.3", ecosystem="npm"
    )
    osv_payload = {"vulns": [{
        "id": "GHSA-abcd-1234-efgh", "aliases": ["CVE-2026-0001"],
        "summary": "Demo vulnerability",
        "affected": [{"package": {"name": "demo-pkg", "ecosystem": "npm"},
                       "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.4"}]}]}]
    }]}

    def fake_get(url, params=None):
        assert url == providers.GITHUB_ADVISORIES_URL
        return []

    def fake_post(url, payload):
        assert url == providers.OSV_QUERY_URL
        assert payload == {"package": {"name": "demo-pkg", "ecosystem": "npm"}, "version": "1.2.3"}
        return osv_payload

    monkeypatch.setattr(providers, "_get_json", fake_get)
    monkeypatch.setattr(providers, "_post_json", fake_post)
    records, checked, errors = providers.retrieve_intelligence(request_value)

    assert "OSV" in checked
    assert not errors
    osv = [item for item in records if item.source == "OSV"]
    assert len(osv) == 1
    generated = _generated_rules(osv)
    assert generated and generated[0].version_exact == "1.2.3"


def test_osv_id_lookup_never_creates_exact_version_rule_without_package_query(monkeypatch):
    from nlp_engine.intelligence import providers

    request_value = IntelligenceLookupRequest(
        product_name="demo-pkg", vendor="Demo", version="1.2.3", ecosystem="npm",
        cve_ids=["CVE-2026-0001"],
    )
    advisory = {"id": "GHSA-abcd-1234-efgh", "aliases": ["CVE-2026-0001"],
                "summary": "Demo vulnerability",
                "affected": [{"package": {"name": "demo-pkg", "ecosystem": "npm"}}]}

    def fake_get(url, params=None):
        if url.endswith("/v1/vulns/CVE-2026-0001"):
            return advisory
        if url == providers.NVD_CVE_URL:
            return {"vulnerabilities": []}
        if url == providers.CISA_KEV_URL:
            return {"catalogVersion": "test", "dateReleased": "2026-12-16", "vulnerabilities": []}
        if url == providers.GITHUB_ADVISORIES_URL:
            return []
        raise AssertionError(f"Unexpected URL: {url}")

    def fake_post(url, payload):
        # This fixture isolates ID lookup; the accompanying exact package query
        # returns no rows and must not create an applicability assertion.
        return {"vulns": []}

    monkeypatch.setattr(providers, "_get_json", fake_get)
    monkeypatch.setattr(providers, "_post_json", fake_post)
    monkeypatch.setattr(providers, "_kev_cache", None)
    records, checked, errors = providers.retrieve_intelligence(request_value)

    assert "OSV" in checked
    assert not errors
    osv = [item for item in records if item.source == "OSV"]
    assert len(osv) == 1
    assert _generated_rules(osv) == []
