from __future__ import annotations

import logging

from nlp_engine.intelligence.providers import retrieve_intelligence
from nlp_engine.intelligence.schemas import (
    IntelligenceAssessmentRequest,
    IntelligenceAssessmentResponse,
    IntelligenceEvidence,
    IntelligenceLookupRequest,
    IntelligenceLookupResponse,
)
from nlp_engine.matching.engine import (
    ApplicabilityRule,
    VulnerabilityApplicabilityMatcher,
)
from nlp_engine.matching.schema import VulnerabilityMatchInput

logger = logging.getLogger(__name__)


def lookup_threat_intelligence(request: IntelligenceLookupRequest) -> IntelligenceLookupResponse:
    records, checked, errors = retrieve_intelligence(request)
    from nlp_engine.intelligence.providers import utc_now
    return IntelligenceLookupResponse(retrieved_at=utc_now(), records=records,
                                      sources_checked=checked, provider_errors=errors)


def _generated_rules(records: list[IntelligenceEvidence]) -> list[ApplicabilityRule]:
    rules: list[ApplicabilityRule] = []
    for record in records:
        for raw in record.details.get("matching_rules", []):
            try:
                rules.append(ApplicabilityRule.model_validate(raw))
            except (TypeError, ValueError) as exc:
                # Malformed upstream ranges remain evidence only; record why they were skipped.
                logger.warning(
                    "Skipping unsupported threat-intelligence matching rule (%s)",
                    type(exc).__name__,
                )
                continue
    return rules


def assess_asset_applicability(request: IntelligenceAssessmentRequest) -> IntelligenceAssessmentResponse:
    component = request.component
    lookup_request = IntelligenceLookupRequest(
        product_name=component.product_name, vendor=component.vendor, version=component.version,
        ecosystem=component.ecosystem, cve_ids=request.vulnerability_ids,
    )
    lookup = lookup_threat_intelligence(lookup_request)
    local = VulnerabilityApplicabilityMatcher.from_json()
    matcher = VulnerabilityApplicabilityMatcher([*local.rules, *_generated_rules(lookup.records)])
    results = matcher.evaluate(VulnerabilityMatchInput(components=[component], vulnerability_ids=request.vulnerability_ids))
    return IntelligenceAssessmentResponse(
        asset_id=request.asset_id, finding_id=request.finding_id, lookup=lookup, matches=results,
        assessment_note=("Results use source records returned for this exact query. NVD descriptions and CISA KEV exploitation status are context, not independent proof of product-version applicability. Unsupported ranges and conflicting sources fail closed."),
    )
