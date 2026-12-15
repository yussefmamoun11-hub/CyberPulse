"""Missing Day 2 applicability edge cases; does not repeat the existing smoke tests."""

import pytest

from nlp_engine.matching.engine import (
    ApplicabilityRule,
    VulnerabilityApplicabilityMatcher,
)
from nlp_engine.matching.schema import SoftwareComponent, VulnerabilityMatchInput


CVE = "CVE-2026-12345"


def component(*, version="9.0", vendor="OpenBSD", product="OpenSSH", ecosystem="Linux", scheme=None):
    return SoftwareComponent(
        product_name=product,
        vendor=vendor,
        version=version,
        ecosystem=ecosystem,
        version_scheme=scheme,
    )


def rule(**overrides):
    values = {
        "vulnerability_id": CVE,
        "product_name": "OpenSSH",
        "vendor": "OpenBSD",
        "ecosystem": "Linux",
        "version_start_including": "8.0",
        "version_end_excluding": "9.5",
        "status": "affected",
        "confidence": 0.97,
        "evidence": "Vendor advisory lists OpenSSH >= 8.0 and < 9.5.",
        "source_reference": "https://security.example.test/advisory/CVE-2026-12345",
    }
    values.update(overrides)
    return ApplicabilityRule(**values)


def evaluate(rules, component_value=None, vulnerability_ids=None):
    request = VulnerabilityMatchInput(
        components=[component_value or component()],
        vulnerability_ids=vulnerability_ids or [CVE],
    )
    return VulnerabilityApplicabilityMatcher(rules).evaluate(request)


def test_missing_installed_version_is_unknown_not_needs_review():
    result = evaluate([rule()], component(version=None))[0]
    assert result.status == "unknown"
    assert "version is missing" in result.explanation


def test_explicit_not_affected_rule_is_returned():
    result = evaluate(
        [rule(version_exact="9.6", version_start_including=None, version_end_excluding=None, status="not_affected")],
        component(version="9.6"),
    )[0]
    assert result.status == "not_affected"
    assert result.evidence
    assert result.source_references


def test_complete_affected_range_proves_outside_version_not_affected():
    result = evaluate(
        [rule(complete_affected_range=True)], component(version="9.6")
    )[0]
    assert result.status == "not_affected"


def test_incomplete_affected_range_outside_version_remains_unknown():
    result = evaluate([rule()], component(version="9.6"))[0]
    assert result.status == "unknown"


@pytest.mark.parametrize(
    ("version", "expected"),
    [("8.0", "affected"), ("9.4.9", "affected"), ("9.5", "unknown"), ("7.9.9", "unknown")],
)
def test_inclusive_lower_and_exclusive_upper_boundaries(version, expected):
    assert evaluate([rule()], component(version=version))[0].status == expected


def test_exclusive_lower_and_inclusive_upper_boundaries():
    bounded = rule(
        version_start_including=None,
        version_start_excluding="8.0",
        version_end_excluding=None,
        version_end_including="9.0",
    )
    assert evaluate([bounded], component(version="8.0"))[0].status == "unknown"
    assert evaluate([bounded], component(version="9.0"))[0].status == "affected"


def test_vendor_mismatch_never_proves_not_affected():
    result = evaluate([rule()], component(vendor="Cisco"))[0]
    assert result.status == "unknown"


def test_near_product_name_collision_requires_review():
    result = evaluate([rule()], component(product="OpenSSHH"))[0]
    assert result.status == "needs_review"


def test_conflicting_matching_sources_require_review():
    affected = rule(version_exact="9.0", version_start_including=None, version_end_excluding=None)
    not_affected = rule(
        version_exact="9.0",
        version_start_including=None,
        version_end_excluding=None,
        status="not_affected",
        evidence="A second source conflicts with the first source.",
        source_reference="https://security.example.test/second-source",
    )
    result = evaluate([affected, not_affected], component(version="9.0"))[0]
    assert result.status == "needs_review"
    assert len(result.evidence) == 2
    assert len(result.source_references) == 2


def test_multiple_vulnerability_ids_are_evaluated_independently():
    second_id = "CVE-2026-54321"
    result = evaluate(
        [rule(), rule(vulnerability_id=second_id, version_exact="9.0", version_start_including=None, version_end_excluding=None)],
        component(version="9.0"),
        [CVE, second_id, "CVE-2026-99999"],
    )
    assert [item.vulnerability_id for item in result] == [CVE, second_id, "CVE-2026-99999"]
    assert [item.status for item in result] == ["affected", "affected", "unknown"]


def test_semver_prerelease_ordering_is_respected():
    semver_rule = rule(
        ecosystem="npm",
        version_scheme="semver",
        version_start_including="1.2.3-beta.1",
        version_end_excluding=None,
        version_end_including="1.2.3",
    )
    assert evaluate(
        [semver_rule],
        component(version="1.2.3-beta.2", ecosystem="npm", scheme="semver"),
    )[0].status == "affected"
    assert evaluate(
        [semver_rule],
        component(version="1.2.3-rc.1", ecosystem="npm", scheme="semver"),
    )[0].status == "affected"


def test_invalid_component_version_requires_review():
    result = evaluate([rule()], component(version="not-a-version"))[0]
    assert result.status == "needs_review"


def test_similar_vendor_name_is_ambiguous_and_requires_review():
    result = evaluate([rule()], component(vendor="OpenBSDd"))[0]
    assert result.status == "needs_review"
