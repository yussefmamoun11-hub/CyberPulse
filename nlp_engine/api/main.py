from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import ValidationError

from nlp_engine.api.day3_routes import router as day3_router
from nlp_engine.api.pipeline import MODEL_ID, build_pipeline
from nlp_engine.api.schemas import (
    ApplicabilityRequest,
    ApplicabilityResponse,
    InferenceRequest,
    InferenceResponse,
)
from nlp_engine.matching.engine import VulnerabilityApplicabilityMatcher
from nlp_engine.matching.schema import VulnerabilityMatchInput

app = FastAPI(
    title="CyberPulse NLP Service",
    version="2.0.0",
    description="Trained nine-class intent, fine-tuned cybersecurity NER, trained relation extraction, context and evidence-backed applicability.",
)


app.include_router(day3_router)


def collect_missing_information(
    *,
    intent: str,
    entities: list[dict],
    resolved_references: list[dict],
    active_entities: list[str] | None = None,
) -> list[str]:
    """Return minimum missing inputs without treating stale context as current evidence."""
    known = {
        str(item.get("entity_type"))
        for item in [*entities, *resolved_references]
        if isinstance(item, dict) and item.get("entity_type")
    }
    missing: list[str] = []
    if intent == "VERSION_ANALYSIS":
        if not known.intersection({"SOFTWARE", "PRODUCT", "ASSET"}):
            missing.append("software, product, or asset name")
        if "VERSION" not in known:
            missing.append("exact installed software version")
    elif intent == "VULNERABILITY_LOOKUP":
        if not known.intersection({"CVE", "ADVISORY", "SOFTWARE", "PRODUCT", "VULNERABILITY_TYPE"}):
            missing.append("CVE, advisory, or software name")
    elif intent == "ASSET_INFORMATION":
        if not entities and not resolved_references and not active_entities:
            missing.append("asset name or identifier")
    elif intent == "RISK_ASSESSMENT":
        if not known.intersection({"ASSET", "SOFTWARE", "PRODUCT", "CVE", "FINDING", "VULNERABILITY_TYPE"}):
            missing.append("asset, software, finding, or vulnerability to assess")
    elif intent == "REMEDIATION_REQUEST":
        if not known.intersection({"ASSET", "SOFTWARE", "PRODUCT", "CVE", "FINDING", "VULNERABILITY_TYPE"}):
            missing.append("target asset, component, finding, or vulnerability")
    elif intent == "VERIFICATION_REQUEST" and not known.intersection(
        {"ASSET", "SOFTWARE", "PRODUCT", "CVE", "FINDING", "ADVISORY"}
    ):
        missing.append("target asset, component, finding, or vulnerability")
    return missing


def build_reply(
    intent: str,
    confidence: float,
    entities: list[dict],
    missing: list[str],
    matching: list[dict],
) -> str:
    if intent == "UNKNOWN":
        return "I could not confidently classify this as a supported cybersecurity request. Please clarify the asset, software, vulnerability, alert, or security action you want to analyze."
    if missing:
        labels = ", ".join(missing)
        return f"I identified a {intent.lower().replace('_', ' ')} request, but need more information before giving a reliable assessment: {labels}. I will not assume missing product or version details."
    names = (
        "; ".join(f"{item['entity_type']}: {item['text']}" for item in entities[:8])
        or "no supported named entities"
    )
    if matching:
        outcomes = "; ".join(
            f"{item['vulnerability_id']}={item['status']}" for item in matching[:5]
        )
        return f"Request classified as {intent} (baseline score {confidence:.2f}). Detected {names}. Applicability results: {outcomes}. The decision is limited to the supplied evidence and source references."
    limitation = (
        "This NLP response does not itself perform live threat-intelligence retrieval, "
        "operational remediation, or verification; those claims require explicit results "
        "from the connected platform or trusted sources."
    )
    if intent == "VERIFICATION_REQUEST":
        limitation = (
            "This response identifies a verification request; it does not assert that "
            "a patch, control, or remediation was verified. A verification result is required."
        )
    elif intent == "REMEDIATION_REQUEST":
        limitation = (
            "This response classifies a remediation request; it does not assert that "
            "a remediation action was executed."
        )
    elif intent == "THREAT_INTELLIGENCE_QUERY":
        limitation = (
            "This NLP endpoint does not perform a live threat-intelligence lookup; "
            "source-backed results must be supplied by the connected platform."
        )
    return f"Request classified as {intent} (baseline score {confidence:.2f}). Detected {names}. {limitation}"


@app.get("/")
def root():
    return {
        "service": "CyberPulse NLP",
        "version": "2.0.0",
        "inference": "/api/v1/infer",
    }


@app.get("/health")
def health():
    try:
        build_pipeline()
    except Exception as exc:
        raise HTTPException(
            status_code=503, detail="One or more trained NLP artifacts are unavailable"
        ) from exc
    return {"status": "ok", "model_id": MODEL_ID}


@app.post("/api/v1/infer", response_model=InferenceResponse)
def infer(request: InferenceRequest):
    if not request.text.strip():
        raise HTTPException(status_code=422, detail="text must not be empty")
    try:
        pipeline = build_pipeline()
        context = request.context
        enriched_text, resolved_references = pipeline["context"].enrich_for_intent(
            request.text, context
        )
        domain_result = pipeline["domain"].predict(enriched_text)
        intent_result = pipeline["intent"].predict(enriched_text)

        # The intent classifier has its own cybersecurity vocabulary guard.
        # Preserve supported security intents when the domain model is
        # uncertain about short follow-ups or security-specific product names.
        if not domain_result["is_cybersecurity"] and not intent_result["supported"]:
            intent_result = {
                "intent": "UNKNOWN",
                "confidence": 0.0,
                "supported": False,
            }
        ner_result = pipeline["ner"].predict(request.text)
        relation_intents = {
            "VULNERABILITY_LOOKUP",
            "ASSET_INFORMATION",
            "VERSION_ANALYSIS",
            "THREAT_INTELLIGENCE_QUERY",
            "RISK_ASSESSMENT",
            "REMEDIATION_REQUEST",
            "VERIFICATION_REQUEST",
            "MONITORING_ALERT_QUERY",
        }
        relation_result = (
            pipeline["relations"].predict(request.text, ner_result)
            if len(ner_result.entities) >= 2
            and intent_result["intent"] in relation_intents
            else None
        )
        relation_items = (
            [item.model_dump(mode="json") for item in relation_result.relations]
            if relation_result
            else []
        )
        entity_items = [item.model_dump(mode="json") for item in ner_result.entities]

        matching_request = request.matching_request
        if matching_request is None:
            candidate = context.metadata.get("matching_request")
            if isinstance(candidate, dict):
                matching_request = VulnerabilityMatchInput.model_validate(candidate)
        if matching_request:
            matcher = VulnerabilityApplicabilityMatcher(
                [*pipeline["matching"].rules, *request.matching_rules]
            )
            matching_results = matcher.evaluate(matching_request)
        else:
            matching_results = []
        missing = collect_missing_information(
            intent=intent_result["intent"],
            entities=entity_items,
            resolved_references=resolved_references,
            active_entities=context.active_entities,
        )

        reply_text = build_reply(
            intent_result["intent"],
            intent_result["confidence"],
            entity_items,
            missing,
            [x.model_dump(mode="json") for x in matching_results],
        )
        updated_context = pipeline["context"].update(
            context,
            user_text=request.text,
            assistant_text=reply_text,
            entities=entity_items,
            intent=intent_result["intent"],
            model_id=MODEL_ID,
            missing_information=missing,
        )
        meta = dict(updated_context.metadata)
        if resolved_references:
            meta["resolved_references"] = resolved_references
        updated_context.metadata = meta
        return InferenceResponse(
            intent=intent_result["intent"],
            intent_confidence=intent_result["confidence"],
            entities=entity_items,
            relations=relation_items,
            updated_context=updated_context.model_dump(mode="json"),
            reply_text=reply_text,
            model_id=MODEL_ID,
            processing_status="success",
            matching_results=matching_results,
            missing_information=missing,
        )
    except (ValueError, TypeError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail="NLP inference failed safely"
        ) from exc


@app.post("/api/v1/match/applicability", response_model=ApplicabilityResponse)
def match_applicability(request: ApplicabilityRequest):
    try:
        pipeline_matcher = build_pipeline()["matching"]
        matcher = VulnerabilityApplicabilityMatcher(
            [*pipeline_matcher.rules, *request.rules]
        )
        match_input = VulnerabilityMatchInput.model_validate(
            request.model_dump(exclude={"rules"})
        )
        results = matcher.evaluate(match_input)
        return ApplicabilityResponse(results=results)
    except (ValueError, TypeError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
