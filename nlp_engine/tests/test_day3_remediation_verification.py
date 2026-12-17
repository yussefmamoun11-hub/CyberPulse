from nlp_engine.intelligence.remediation import assess_remediation
from nlp_engine.intelligence.schemas import (
    IntelligenceEvidence,
    RemediationAssessmentRequest,
    VerificationAssessmentRequest,
)
from nlp_engine.intelligence.verification import assess_verification
from nlp_engine.matching.schema import SoftwareComponent


def component():
    return SoftwareComponent(product_name="demo-pkg", version="1.2.3", ecosystem="npm")


def test_affected_match_gets_recommendation_without_execution():
    evidence = IntelligenceEvidence(source="OSV", identifier="GHSA-abcd-1234-efgh",
        url="https://osv.dev/vulnerability/GHSA-abcd-1234-efgh", retrieved_at="2026-12-16T00:00:00Z",
        package_name="demo-pkg", ecosystem="npm", first_patched_version="1.2.4", aliases=["CVE-2026-0001"])
    response = assess_remediation(RemediationAssessmentRequest(match_status="affected", component=component(),
        vulnerability_id="CVE-2026-0001", asset_id="asset-1", finding_id="finding-1", evidence=[evidence]))
    assert response.status == "recommendations_available"
    assert "1.2.4" in response.recommendations[0].action
    assert response.recommendations[0].execution_status == "not_executed"
    assert response.recommendations[0].asset_id == "asset-1"


def test_unknown_match_never_gets_specific_remediation():
    response = assess_remediation(RemediationAssessmentRequest(match_status="unknown", component=component(), vulnerability_id="CVE-2026-0001"))
    assert response.status == "analyst_review_required"
    assert response.recommendations == []


def test_user_reported_fix_is_not_technical_verification():
    result = assess_verification(VerificationAssessmentRequest(remediation_reported_by_user=True))
    assert result.status == "needs_review" and not result.verified


def test_passing_technical_evidence_and_exact_fixed_version_verifies():
    result = assess_verification(VerificationAssessmentRequest(
        asset_id="asset-1", finding_id="finding-1", observed_version="1.2.4",
        expected_fixed_version="1.2.4", technical_check_passed=True,
        technical_evidence_reference="EV-1001"))
    assert result.status == "verified" and result.verified


def test_version_mismatch_does_not_verify():
    result = assess_verification(VerificationAssessmentRequest(
        observed_version="1.2.3", expected_fixed_version="1.2.4",
        technical_check_passed=True, technical_evidence_reference="EV-1002"))
    assert result.status == "not_verified" and not result.verified


def test_missing_evidence_reference_prevents_verification():
    result = assess_verification(VerificationAssessmentRequest(
        observed_version="1.2.4", expected_fixed_version="1.2.4", technical_check_passed=True))
    assert result.status == "needs_review" and not result.verified
