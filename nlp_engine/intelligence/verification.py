from __future__ import annotations

from nlp_engine.intelligence.schemas import (
    VerificationAssessmentRequest,
    VerificationAssessmentResponse,
)


def assess_verification(request: VerificationAssessmentRequest) -> VerificationAssessmentResponse:
    reference = (request.technical_evidence_reference or "").strip() or None
    observed = (request.observed_version or "").strip()
    expected = (request.expected_fixed_version or "").strip()
    if request.technical_check_passed and reference and observed and expected:
        if observed == expected:
            return VerificationAssessmentResponse(
                status="verified", asset_id=request.asset_id, finding_id=request.finding_id,
                verified=True,
                explanation="The supplied technical check passed and the observed version exactly matches the expected fixed version. The referenced evidence still needs to be retained by the platform.",
                evidence_reference=reference,
            )
        return VerificationAssessmentResponse(
            status="not_verified", asset_id=request.asset_id, finding_id=request.finding_id,
            verified=False,
            explanation="The technical check did not demonstrate the exact expected fixed version. Do not close the finding as verified.",
            evidence_reference=reference,
        )
    if request.remediation_reported_by_user:
        explanation = "A user reported the remediation, but no passing technical check with a retained evidence reference and observed fixed version was supplied. This is not verified."
    else:
        explanation = "Insufficient technical evidence. Verification requires a passing technical check, an observed version, an expected fixed version, and an evidence reference."
    return VerificationAssessmentResponse(
        status="needs_review", asset_id=request.asset_id, finding_id=request.finding_id,
        verified=False, explanation=explanation, evidence_reference=reference,
    )
