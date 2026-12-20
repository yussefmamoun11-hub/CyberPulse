from __future__ import annotations

from nlp_engine.intelligence.schemas import (
    RemediationAssessmentRequest,
    RemediationAssessmentResponse,
    RemediationRecommendation,
)


def assess_remediation(request: RemediationAssessmentRequest) -> RemediationAssessmentResponse:
    if request.match_status != "affected":
        return RemediationAssessmentResponse(
            status="analyst_review_required" if request.match_status in {"unknown", "needs_review"} else "no_action_indicated",
            recommendations=[],
            note="A concrete remediation recommendation is generated only for an evidence-backed affected result. No action was executed.",
        )
    refs: list[str] = []
    recommendations: list[RemediationRecommendation] = []
    target_id = request.vulnerability_id.strip().upper()
    relevant_evidence = [item for item in request.evidence
                         if target_id == item.identifier.upper()
                         or target_id in {alias.upper() for alias in item.aliases}]
    for item in relevant_evidence:
        if item.source not in {"OSV", "GITHUB_ADVISORY", "CISA_KEV", "NVD"}:
            continue
        refs.append(item.url)
        if item.first_patched_version and item.package_name and item.package_name.casefold() == request.component.product_name.casefold():
            recommendations.append(RemediationRecommendation(
                action=f"Plan an upgrade of {request.component.product_name} to {item.first_patched_version}, then run a technical retest.",
                basis=f"The supplied {item.source} record identifies {item.first_patched_version} as a first patched version. Confirm vendor applicability and deployment compatibility before change.",
                source_references=[item.url], asset_id=request.asset_id, finding_id=request.finding_id,
            ))
        if item.required_action:
            recommendations.append(RemediationRecommendation(
                action=item.required_action,
                basis="CISA KEV requiredAction from the source record; validate that it applies to this exact asset and product version.",
                source_references=[item.url], asset_id=request.asset_id, finding_id=request.finding_id,
            ))
    if not recommendations:
        recommendations.append(RemediationRecommendation(
            action=f"Review the vendor advisory for {request.vulnerability_id}; identify a vendor-confirmed fixed release or mitigation before scheduling a change.",
            basis="No machine-readable first-patched version or required action was present in the supplied source records. A specific fixed version is not inferred.",
            source_references=list(dict.fromkeys(refs)), asset_id=request.asset_id, finding_id=request.finding_id,
        ))
    # Dedupe identical actions without discarding source provenance.
    unique = {}
    for item in recommendations:
        key = item.action.casefold()
        if key not in unique:
            unique[key] = item
        else:
            unique[key].source_references = list(dict.fromkeys([*unique[key].source_references, *item.source_references]))
    return RemediationAssessmentResponse(
        status="recommendations_available", recommendations=list(unique.values()),
        note="Recommendations only. This endpoint does not execute commands, change hosts, create tickets, or mark a finding fixed. Technical verification is a separate step.",
    )
