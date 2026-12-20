from fastapi import APIRouter, HTTPException
from pydantic import ValidationError

from nlp_engine.intelligence.remediation import assess_remediation
from nlp_engine.intelligence.schemas import (
    IntelligenceAssessmentRequest,
    IntelligenceAssessmentResponse,
    IntelligenceLookupRequest,
    IntelligenceLookupResponse,
    RemediationAssessmentRequest,
    RemediationAssessmentResponse,
    VerificationAssessmentRequest,
    VerificationAssessmentResponse,
)
from nlp_engine.intelligence.service import (
    assess_asset_applicability,
    lookup_threat_intelligence,
)
from nlp_engine.intelligence.verification import assess_verification

router = APIRouter(tags=["Day 3 Security Intelligence"])


@router.post("/api/v1/intelligence/lookup", response_model=IntelligenceLookupResponse)
def intelligence_lookup(request: IntelligenceLookupRequest):
    try:
        return lookup_threat_intelligence(request)
    except (ValueError, TypeError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/api/v1/intelligence/assess", response_model=IntelligenceAssessmentResponse)
def intelligence_assess(request: IntelligenceAssessmentRequest):
    try:
        return assess_asset_applicability(request)
    except (ValueError, TypeError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Threat intelligence assessment failed safely") from exc


@router.post("/api/v1/remediation/assess", response_model=RemediationAssessmentResponse)
def remediation_assess(request: RemediationAssessmentRequest):
    try:
        return assess_remediation(request)
    except (ValueError, TypeError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/api/v1/verification/assess", response_model=VerificationAssessmentResponse)
def verification_assess(request: VerificationAssessmentRequest):
    try:
        return assess_verification(request)
    except (ValueError, TypeError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
