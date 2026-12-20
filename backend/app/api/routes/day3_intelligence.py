"""Backend orchestration for Day 3 NLP intelligence."""
# ruff: noqa: B008
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, joinedload

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.conversations_and_actions import RemediationRecord
from app.models.identity_and_assets import Asset, SoftwareVersion, User
from app.models.vulnerabilities_and_findings import Evidence, Finding
from app.services.nlp_client import (
    NLPServiceError,
)
from app.services.nlp_day3_client import (
    NLPDay3Client,
    get_nlp_day3_client,
)

router = APIRouter(
    prefix="/api/v1/day3",
    tags=["Day 3 Security Intelligence"],
)

VALID_MATCH_STATES = {
    "affected",
    "not_affected",
    "unknown",
    "needs_review",
}


class VerificationAssessmentInput(BaseModel):
    remediation_reported_by_user: bool = False
    observed_version: str | None = None
    expected_fixed_version: str | None = None
    technical_evidence_id: int | None = Field(default=None, gt=0)


def get_owned_finding(
    finding_id: int,
    db: Session,
    current_user: User,
) -> Finding:
    finding = (
        db.query(Finding)
        .join(Asset)
        .options(
            joinedload(Finding.software_version)
            .joinedload(SoftwareVersion.technology)
        )
        .filter(
            Finding.id == finding_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )

    if finding is None:
        raise HTTPException(
            status_code=404,
            detail="Finding not found",
        )

    return finding


def get_component(finding: Finding) -> dict[str, Any]:
    software_version = finding.software_version

    if software_version is None or software_version.technology is None:
        raise HTTPException(
            status_code=422,
            detail=(
                "Finding must be linked to a software version "
                "before applicability assessment."
            ),
        )

    technology = software_version.technology

    return {
        "product_name": technology.name,
        "vendor": technology.vendor,
        "version": software_version.version,
        "product_identifier": software_version.cpe,
    }


def call_nlp(
    client: NLPDay3Client,
    path: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    try:
        return client.post(path, payload)
    except NLPServiceError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
        ) from exc


def validate_matches(result: dict[str, Any]) -> list[dict[str, Any]]:
    matches = result.get("matches")

    if not isinstance(matches, list) or not matches:
        raise HTTPException(
            status_code=502,
            detail="NLP returned no valid applicability matches.",
        )

    for match in matches:
        if not isinstance(match, dict):
            raise HTTPException(
                status_code=502,
                detail="NLP returned an invalid match.",
            )

        if match.get("status") not in VALID_MATCH_STATES:
            raise HTTPException(
                status_code=502,
                detail="NLP returned an unsupported applicability state.",
            )

        confidence = match.get("confidence")
        if (
            not isinstance(confidence, (int, float))
            or isinstance(confidence, bool)
            or not 0 <= confidence <= 1
        ):
            raise HTTPException(
                status_code=502,
                detail="NLP returned an invalid confidence score.",
            )

    return matches


@router.post(
    "/findings/{finding_id}/assess",
    status_code=status.HTTP_200_OK,
)
def assess_finding(
    finding_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    nlp: NLPDay3Client = Depends(get_nlp_day3_client),
):
    finding = get_owned_finding(finding_id, db, current_user)
    component = get_component(finding)

    payload = {
        "component": component,
        "vulnerability_ids": [finding.vulnerability.cve_id],
        "asset_id": str(finding.asset_id),
        "finding_id": str(finding.id),
    }

    result = call_nlp(
        nlp,
        "/api/v1/intelligence/assess",
        payload,
    )

    matches = validate_matches(result)

    matching_result = next(
        (
            item for item in matches
            if item.get("vulnerability_id", "").upper()
            == finding.vulnerability.cve_id.upper()
        ),
        None,
    )

    if matching_result is None:
        raise HTTPException(
            status_code=502,
            detail="NLP response did not contain the requested vulnerability.",
        )

    state = matching_result["status"]

    finding.applicability_status = state
    finding.confidence_score = matching_result["confidence"]
    finding.applicability_reason = matching_result.get("explanation", "")

    evidence_payload = {
        "assessment": matching_result,
        "lookup": result.get("lookup", {}),
        "assessment_note": result.get("assessment_note", ""),
    }

    evidence = Evidence(
        finding_id=finding.id,
        evidence_type="nlp_applicability_assessment",
        source_tool="CyberPulse NLP Day 3",
        raw_data=json.dumps(evidence_payload, ensure_ascii=False, default=str),
        structured_data=evidence_payload,
    )

    db.add(evidence)

    try:
        db.commit()
        db.refresh(finding)
        db.refresh(evidence)
    except Exception:
        db.rollback()
        raise

    return {
        "finding_id": finding.id,
        "vulnerability_id": finding.vulnerability.cve_id,
        "applicability_status": finding.applicability_status,
        "confidence_score": finding.confidence_score,
        "applicability_reason": finding.applicability_reason,
        "evidence_id": evidence.id,
        "assessment_note": result.get("assessment_note", ""),
    }


@router.post(
    "/findings/{finding_id}/remediation",
    status_code=status.HTTP_201_CREATED,
)
def recommend_remediation(
    finding_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    nlp: NLPDay3Client = Depends(get_nlp_day3_client),
):
    finding = get_owned_finding(finding_id, db, current_user)

    if finding.applicability_status != "affected":
        raise HTTPException(
            status_code=409,
            detail=(
                "Remediation recommendations require an affected finding. "
                "Unknown and needs_review require analyst review."
            ),
        )

    evidence = (
        db.query(Evidence)
        .filter(
            Evidence.finding_id == finding.id,
            Evidence.evidence_type == "nlp_applicability_assessment",
        )
        .order_by(Evidence.id.desc())
        .first()
    )

    if evidence is None or not evidence.structured_data:
        raise HTTPException(
            status_code=409,
            detail="Run applicability assessment before remediation.",
        )

    component = get_component(finding)
    stored = evidence.structured_data
    lookup_records = stored.get("lookup", {}).get("records", [])

    payload = {
        "match_status": finding.applicability_status,
        "component": component,
        "vulnerability_id": finding.vulnerability.cve_id,
        "asset_id": str(finding.asset_id),
        "finding_id": str(finding.id),
        "evidence": lookup_records,
    }

    result = call_nlp(
        nlp,
        "/api/v1/remediation/assess",
        payload,
    )

    recommendations = result.get("recommendations", [])
    if not isinstance(recommendations, list):
        raise HTTPException(
            status_code=502,
            detail="NLP returned invalid remediation recommendations.",
        )

    created = []

    for item in recommendations:
        if not isinstance(item, dict) or not item.get("action"):
            continue

        summary = str(item["action"])[:500]
        basis = str(item.get("basis", "NLP recommendation"))
        references = item.get("source_references", [])

        record = RemediationRecord(
            finding_id=finding.id,
            action_type="security_patch",
            action_source="recommended",
            summary=summary,
            steps_taken=json.dumps(
                {
                    "basis": basis,
                    "source_references": references,
                    "execution_status": "not_executed",
                    "verification_required": True,
                },
                ensure_ascii=False,
            ),
            status="planned",
            performed_by="CyberPulse NLP",
        )

        db.add(record)
        created.append(record)

    try:
        db.commit()
        for record in created:
            db.refresh(record)
    except Exception:
        db.rollback()
        raise

    return {
        "finding_id": finding.id,
        "status": result.get("status"),
        "note": result.get("note", ""),
        "execution_performed": False,
        "recommendations": [
            {
                "id": item.id,
                "summary": item.summary,
                "status": item.status,
                "action_source": item.action_source,
            }
            for item in created
        ],
    }


@router.post(
    "/findings/{finding_id}/verification-assessment",
)
def assess_verification(
    finding_id: int,
    request: VerificationAssessmentInput,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    nlp: NLPDay3Client = Depends(get_nlp_day3_client),
):
    finding = get_owned_finding(finding_id, db, current_user)

    evidence_reference = None

    if request.technical_evidence_id is not None:
        evidence = (
            db.query(Evidence)
            .filter(
                Evidence.id == request.technical_evidence_id,
                Evidence.finding_id == finding.id,
            )
            .first()
        )

        if evidence is None:
            raise HTTPException(
                status_code=404,
                detail="Technical evidence not found for this finding.",
            )

        evidence_reference = str(evidence.id)

    # User-reported remediation is not independent technical verification.
    # This endpoint deliberately never promotes user-supplied claims to proof.
    payload = {
        "asset_id": str(finding.asset_id),
        "finding_id": str(finding.id),
        "remediation_reported_by_user": request.remediation_reported_by_user,
        "observed_version": request.observed_version,
        "expected_fixed_version": request.expected_fixed_version,
        "technical_check_passed": False,
        "technical_evidence_reference": evidence_reference,
    }

    result = call_nlp(
        nlp,
        "/api/v1/verification/assess",
        payload,
    )

    result["verification_persisted"] = False
    result["finding_closed"] = False
    result["note"] = (
        "No finding is closed by this assessment. "
        "Independent trusted scanner evidence is required."
    )

    return result
