from nlp_engine.matching.engine import (
    ApplicabilityRule,
    VulnerabilityApplicabilityMatcher,
)
from nlp_engine.matching.schema import SoftwareComponent, VulnerabilityMatchInput


def component(version="9.0"):
    return SoftwareComponent(
        product_name="OpenSSH", vendor="OpenBSD", version=version, ecosystem="Linux"
    )


def test_explicit_affected_version_range():
    rule = ApplicabilityRule(
        vulnerability_id="CVE-2024-1234",
        product_name="OpenSSH",
        vendor="OpenBSD",
        ecosystem="Linux",
        version_start_including="8.0",
        version_end_excluding="9.5",
        status="affected",
        confidence=0.95,
        evidence="Vendor advisory explicitly lists versions >=8.0 and <9.5.",
    )
    results = VulnerabilityApplicabilityMatcher([rule]).evaluate(
        VulnerabilityMatchInput(
            components=[component("9.0")], vulnerability_ids=["CVE-2024-1234"]
        )
    )
    assert results[0].status == "affected"


def test_version_outside_rule_is_unknown_not_assumed_safe():
    rule = ApplicabilityRule(
        vulnerability_id="CVE-2024-1234",
        product_name="OpenSSH",
        version_exact="9.0",
        status="affected",
        evidence="Explicit source record.",
    )
    results = VulnerabilityApplicabilityMatcher([rule]).evaluate(
        VulnerabilityMatchInput(
            components=[component("10.0")], vulnerability_ids=["CVE-2024-1234"]
        )
    )
    assert results[0].status == "unknown"


def test_no_rule_returns_unknown():
    results = VulnerabilityApplicabilityMatcher([]).evaluate(
        VulnerabilityMatchInput(
            components=[component()], vulnerability_ids=["CVE-2024-9999"]
        )
    )
    assert results[0].status == "unknown"
    assert results[0].confidence == 0.0
    assert results[0].evidence == []


def test_unsupported_vendor_version_fails_closed():
    rule = ApplicabilityRule(
        vulnerability_id="CVE-2024-1234",
        product_name="OpenSSH",
        version_start_including="8.0",
        status="affected",
        evidence="Source evidence.",
    )
    results = VulnerabilityApplicabilityMatcher([rule]).evaluate(
        VulnerabilityMatchInput(
            components=[component("9.0p1")], vulnerability_ids=["CVE-2024-1234"]
        )
    )
    assert results[0].status == "needs_review"
