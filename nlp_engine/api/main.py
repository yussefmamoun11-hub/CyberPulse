from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import ValidationError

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
    return f"Request classified as {intent} (baseline score {confidence:.2f}). Detected {names}. This service provides NLP extraction and evidence-gated matching; it does not claim a live threat-intelligence lookup unless a source result is supplied."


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
        missing = []
        if intent_result["intent"] == "VERSION_ANALYSIS":
            current_has_version = any(
                item["entity_type"] == "VERSION" for item in entity_items
            )
            previous = context.metadata.get("last_entities", [])
            previous_has_version = (
                any(
                    isinstance(x, dict) and x.get("entity_type") == "VERSION"
                    for x in previous
                )
                if isinstance(previous, list)
                else False
            )
            if not current_has_version and not previous_has_version:
                missing.append("exact installed software version")
        if (
            intent_result["intent"] == "ASSET_INFORMATION"
            and not entity_items
            and not context.active_entities
        ):
            missing.append("asset name or identifier")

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
