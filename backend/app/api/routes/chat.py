"""Persistent, user-scoped chat API backed by the external NLP service."""
from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.conversations_and_actions import Conversation, Message
from app.models.identity_and_assets import Asset, User
from app.models.vulnerabilities_and_findings import Finding
from app.services.day3_nlp_bridge import run_day3_nlp_workflow
from app.schemas.chat_and_nlp import (
    ChatMessageCreate,
    ChatMessageRead,
    ChatTurnRead,
    ConversationContext,
    ConversationCreate,
    ConversationMessage,
    ConversationRead,
    ExtractedEntity,
    ExtractedRelation,
    NLPInferenceRequest,
    NLPInferenceResponse,
    ConversationContextUpdate,
)
from app.services.nlp_adapter import (
    map_conversation_context,
    map_ner_result,
    map_relation_result,
)
from app.services.nlp_client import (
    NLPInferenceClient,
    NLPServiceInvalidResponse,
    NLPServiceTimeout,
    NLPServiceUnavailable,
    get_nlp_inference_client,
)

router = APIRouter(prefix="/api/v1/chat", tags=["Chat"])

logger = logging.getLogger(__name__)
MAX_CONTEXT_MESSAGES = 20


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def get_owned_conversation(
    conversation_id: int,
    db: Session,
    current_user: User,
) -> Conversation:
    conversation = (
        db.query(Conversation)
        .filter(
            Conversation.id == conversation_id,
            Conversation.user_id == current_user.id,
        )
        .first()
    )
    if conversation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Conversation not found.",
        )
    return conversation


def _conversation_context(
    conversation: Conversation,
    db: Session,
) -> ConversationContext:
    state = conversation.context_state or {}
    if not isinstance(state, dict):
        state = {}

    nlp_conversation_id = state.get("nlp_conversation_id")
    if not isinstance(nlp_conversation_id, str) or not nlp_conversation_id.strip():
        nlp_conversation_id = str(uuid.uuid4())
        state["nlp_conversation_id"] = nlp_conversation_id
        conversation.context_state = state

    metadata = state.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}

    active_entities = state.get("active_entities")
    if not isinstance(active_entities, list):
        active_entities = []

    recent_messages = (
        db.query(Message)
        .filter(Message.conversation_id == conversation.id)
        .order_by(Message.id.desc())
        .limit(MAX_CONTEXT_MESSAGES)
        .all()
    )
    recent_messages.reverse()

    messages = [
        ConversationMessage(role=message.sender, content=message.content)
        for message in recent_messages
        if message.sender in {"user", "assistant", "system"}
    ]

    return ConversationContext(
        active_asset_id=state.get("active_asset_id"),
        active_cve_id=state.get("active_cve_id"),
        active_finding_id=state.get("active_finding_id"),
        last_intent=state.get("last_intent"),
        nlp_conversation_id=nlp_conversation_id,
        messages=messages,
        active_entities=active_entities,
        metadata=metadata,
    )


def _validate_nlp_result(
    text: str,
    raw: Any,
    previous_context: ConversationContext,
) -> NLPInferenceResponse:
    if not isinstance(raw, dict):
        raise NLPServiceInvalidResponse(
            "NLP inference response must be an object."
        )

    raw_entities = raw.get("entities", [])
    raw_relations = raw.get("relations", [])
    if not isinstance(raw_entities, list) or not isinstance(raw_relations, list):
        raise NLPServiceInvalidResponse(
            "NLP entities and relations must be lists."
        )

    ner_result = {"text": text, "entities": raw_entities}
    relation_result = {"text": text, "relations": raw_relations}

    try:
        entities = map_ner_result(ner_result)
        relations = map_relation_result(relation_result, ner_result)

        raw_context = raw.get("updated_context")
        if not isinstance(raw_context, dict):
            raise ValueError("NLP response is missing updated_context.")

        raw_nlp_id = raw_context.get(
            "conversation_id",
            raw_context.get("nlp_conversation_id"),
        )
        expected_nlp_id = previous_context.nlp_conversation_id
        if (
            not isinstance(raw_nlp_id, str)
            or raw_nlp_id != expected_nlp_id
        ):
            raise ValueError(
                "NLP response conversation identifier does not match."
            )

        context_data = previous_context.model_dump(mode="json")
        context_data.update(raw_context)
        context_data.pop("conversation_id", None)
        context_data["nlp_conversation_id"] = expected_nlp_id
        updated_context = ConversationContext.model_validate(context_data)

        reply_text = raw.get("reply_text")
        if not isinstance(reply_text, str) or not reply_text.strip():
            raise ValueError("NLP response is missing reply_text.")

        result = NLPInferenceResponse(
            intent=raw.get("intent"),
            intent_confidence=raw.get("intent_confidence"),
            entities=entities,
            relations=relations,
            updated_context=updated_context,
            reply_text=reply_text,
        )
    except (ValueError, TypeError, ValidationError) as exc:
        raise NLPServiceInvalidResponse(
            "NLP inference service returned an invalid result."
        ) from exc

    return result


@router.post(
    "/conversations",
    response_model=ConversationRead,
    status_code=status.HTTP_201_CREATED,
)
def create_conversation(
    request: ConversationCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    title = (
        request.title.strip()
        if request.title and request.title.strip()
        else "New Security Session"
    )
    conversation = Conversation(
        user_id=current_user.id,
        title=title,
        context_state={
            "nlp_conversation_id": str(uuid.uuid4()),
            "active_entities": [],
            "messages": [],
            "metadata": {},
        },
        is_active=True,
    )
    db.add(conversation)
    db.commit()
    db.refresh(conversation)
    return conversation


@router.get(
    "/conversations",
    response_model=list[ConversationRead],
)
def list_conversations(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(Conversation)
        .filter(Conversation.user_id == current_user.id)
        .order_by(Conversation.updated_at.desc(), Conversation.id.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


@router.get(
    "/conversations/{conversation_id}",
    response_model=ConversationRead,
)
def get_conversation(
    conversation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_owned_conversation(conversation_id, db, current_user)


@router.get(
    "/conversations/{conversation_id}/messages",
    response_model=list[ChatMessageRead],
)
def get_conversation_messages(
    conversation_id: int,
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    get_owned_conversation(conversation_id, db, current_user)
    return (
        db.query(Message)
        .filter(Message.conversation_id == conversation_id)
        .order_by(Message.id.asc())
        .offset(skip)
        .limit(limit)
        .all()
    )


@router.patch(
    "/conversations/{conversation_id}/context",
    response_model=ConversationRead,
)
def update_conversation_context(
    conversation_id: int,
    request: ConversationContextUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Persist backend-owned investigation selectors without requiring a chat message."""
    conversation = get_owned_conversation(conversation_id, db, current_user)
    state = dict(conversation.context_state or {})
    provided = request.model_fields_set

    if "active_asset_id" in provided:
        new_asset_id = request.active_asset_id
        if new_asset_id is not None:
            owned_asset = db.query(Asset).filter(
                Asset.id == new_asset_id,
                Asset.owner_id == current_user.id,
            ).first()
            if owned_asset is None:
                raise HTTPException(status_code=404, detail="Selected asset not found for this user.")
        if new_asset_id != state.get("active_asset_id"):
            state["active_finding_id"] = None
            state["active_cve_id"] = None
        state["active_asset_id"] = new_asset_id

    if "active_finding_id" in provided:
        new_finding_id = request.active_finding_id
        if new_finding_id is None:
            state["active_finding_id"] = None
        else:
            owned_finding = (
                db.query(Finding).join(Asset)
                .filter(
                    Finding.id == new_finding_id,
                    Asset.owner_id == current_user.id,
                )
                .first()
            )
            if owned_finding is None:
                raise HTTPException(status_code=404, detail="Selected finding not found for this user.")
            selected_asset_id = state.get("active_asset_id")
            if selected_asset_id is not None and owned_finding.asset_id != selected_asset_id:
                raise HTTPException(status_code=422, detail="Selected finding does not belong to the selected asset.")
            state["active_asset_id"] = owned_finding.asset_id
            state["active_finding_id"] = owned_finding.id
            state["active_cve_id"] = owned_finding.vulnerability.cve_id

    if "active_cve_id" in provided:
        new_cve_id = request.active_cve_id
        if new_cve_id is not None and not re.fullmatch(r"CVE-\d{4}-\d{4,}", str(new_cve_id), re.IGNORECASE):
            raise HTTPException(status_code=422, detail="active_cve_id must be a valid CVE identifier.")
        if state.get("active_finding_id") is not None and new_cve_id is not None:
            selected_finding = db.query(Finding).filter(
                Finding.id == state["active_finding_id"]
            ).first()
            if selected_finding is not None and selected_finding.vulnerability.cve_id.casefold() != new_cve_id.casefold():
                raise HTTPException(status_code=422, detail="active_cve_id does not match the selected finding.")
        state["active_cve_id"] = new_cve_id

    conversation.context_state = state
    conversation.updated_at = utcnow()
    db.commit()
    db.refresh(conversation)
    return conversation


# DAY3_IMMEDIATE_ASSET_CONTEXT_ENDPOINT

@router.post(
    "/conversations/{conversation_id}/messages",
    response_model=ChatTurnRead,
    status_code=status.HTTP_201_CREATED,
)
def send_message(
    conversation_id: int,
    request: ChatMessageCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    nlp_client: NLPInferenceClient = Depends(get_nlp_inference_client),
):
    content = request.content.strip()
    if not content:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Message content cannot be empty.",
        )

    if (
        request.conversation_id is not None
        and request.conversation_id != conversation_id
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Conversation ID in the request does not match the URL.",
        )

    conversation = get_owned_conversation(
        conversation_id,
        db,
        current_user,
    )

    # Keep the selected Asset/Finding inside this user's persisted conversation.
    if request.context is not None:
        provided = request.context.model_fields_set
        state = dict(conversation.context_state or {})
        if "active_asset_id" in provided:
            new_asset_id = request.context.active_asset_id
            if new_asset_id != state.get("active_asset_id"):
                state["active_finding_id"] = None
                state["active_cve_id"] = None
            state["active_asset_id"] = new_asset_id
        if "active_cve_id" in provided:
            state["active_cve_id"] = request.context.active_cve_id
        if "active_finding_id" in provided:
            state["active_finding_id"] = request.context.active_finding_id

        selected_asset_id = state.get("active_asset_id")
        selected_finding_id = state.get("active_finding_id")
        if selected_finding_id is not None:
            selected_finding = (
                db.query(Finding).join(Asset)
                .filter(Finding.id == selected_finding_id, Asset.owner_id == current_user.id)
                .first()
            )
            if selected_finding is None:
                raise HTTPException(status_code=404, detail="Selected finding not found for this user.")
            if selected_asset_id is not None and selected_finding.asset_id != selected_asset_id:
                raise HTTPException(status_code=422, detail="Selected finding does not belong to the selected asset.")
            selected_asset_id = selected_finding.asset_id
            state["active_asset_id"] = selected_asset_id
            state["active_cve_id"] = selected_finding.vulnerability.cve_id

        if selected_asset_id is not None:
            selected_asset = db.query(Asset).filter(
                Asset.id == selected_asset_id, Asset.owner_id == current_user.id
            ).first()
            if selected_asset is None:
                raise HTTPException(status_code=404, detail="Selected asset not found for this user.")

        selected_cve = state.get("active_cve_id")
        if selected_cve is not None and not re.fullmatch(r"CVE-\d{4}-\d{4,}", str(selected_cve), re.IGNORECASE):
            raise HTTPException(status_code=422, detail="active_cve_id must be a valid CVE identifier.")
        conversation.context_state = state
        db.commit()

    user_message = Message(
        conversation_id=conversation.id,
        sender="user",
        content=content,
    )
    db.add(user_message)
    conversation.updated_at = utcnow()

    # Persist the user's message before calling NLP. A failed upstream
    # request must not erase what the user submitted.
    db.commit()
    db.refresh(user_message)

    context = _conversation_context(conversation, db)
    # Persist the opaque NLP conversation identifier before the upstream call.
    # If NLP is unavailable, a retry must continue the same logical conversation.
    conversation.updated_at = utcnow()
    db.commit()

    request_model = NLPInferenceRequest(
        text=content,
        conversation_id=conversation.id,
        context=context,
    )
    payload = request_model.model_dump(mode="json")
    payload["context"] = map_conversation_context(
        context,
        nlp_conversation_id=context.nlp_conversation_id,
    )
    payload["context"]["metadata"]["cyberpulse_active_context"] = {
        "active_asset_id": context.active_asset_id,
        "active_cve_id": context.active_cve_id,
        "active_finding_id": context.active_finding_id,
    }

    day3_workflow = None
    try:
        raw_result = nlp_client.infer(payload)
        inference = _validate_nlp_result(content, raw_result, context)

        # Only run the Day 3 asset workflow when a real, user-selected context exists.
        # Ordinary chat remains byte-for-byte compatible with the existing response.
        if context.active_asset_id is not None or context.active_finding_id is not None:
            try:
                day3_workflow = run_day3_nlp_workflow(
                    db,
                    user_id=current_user.id,
                    asset_id=context.active_asset_id,
                    active_finding_id=context.active_finding_id,
                    active_cve_id=context.active_cve_id,
                    text=content,
                    intent=inference.intent,
                )
            except Exception:
                logger.exception("Day 3 workflow failed for conversation %s", conversation_id)
                db.rollback()
                conversation = get_owned_conversation(conversation_id, db, current_user)
                day3_workflow = {
                    "status": "integration_unavailable",
                    "summary": "Asset-aware intelligence could not complete this turn. Your chat message remains saved; retry after services recover.",
                }
            if day3_workflow and day3_workflow.get("summary"):
                inference.reply_text = f"{inference.reply_text}\n\n{day3_workflow['summary']}"
    except NLPServiceTimeout as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="NLP service timed out. Your message was saved; retry later.",
        ) from exc
    except NLPServiceUnavailable as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="NLP service is unavailable. Your message was saved; retry later.",
        ) from exc
    except NLPServiceInvalidResponse as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="NLP service returned an invalid response. Your message was saved.",
        ) from exc
    except Exception as exc:
        # Do not leak provider exception details or turn an unexpected NLP
        # processing failure into a fabricated assistant response.
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="NLP processing failed unexpectedly. Your message was saved.",
        ) from exc

    updated_context = inference.updated_context
    if updated_context is None or inference.reply_text is None:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="NLP service response is incomplete. Your message was saved.",
        )

    context_state = updated_context.model_dump(mode="json")
    context_state["nlp_conversation_id"] = updated_context.nlp_conversation_id
    # Preserve Backend-owned selectors; the NLP service owns only its own context state.
    previous_state = dict(conversation.context_state or {})
    for key in ("active_asset_id", "active_cve_id", "active_finding_id"):
        if previous_state.get(key) is not None:
            context_state[key] = previous_state[key]
    if day3_workflow:
        if day3_workflow.get("asset_id") is not None:
            context_state["active_asset_id"] = day3_workflow["asset_id"]
        if day3_workflow.get("cve_ids"):
            context_state["active_cve_id"] = day3_workflow["cve_ids"][0]
        if day3_workflow.get("findings"):
            context_state["active_finding_id"] = day3_workflow["findings"][-1]["finding_id"]
    conversation.context_state = context_state
    if (
        conversation.title == "New Security Session"
        and len(
            db.query(Message)
            .filter(
                Message.conversation_id == conversation.id,
                Message.sender == "user",
            )
            .all()
        ) == 1
    ):
        conversation.title = content[:252] + ("..." if len(content) > 252 else "")
    conversation.updated_at = utcnow()

    relations = [
        relation.model_dump(mode="json")
        for relation in inference.relations
    ]
    entities = [
        entity.model_dump(mode="json")
        for entity in inference.entities
    ]
    nlp_metadata = {
        "intent_confidence": inference.intent_confidence,
        "relations": relations,
        "updated_context": context_state,
        "model_id": raw_result.get("model_id"),
        "processing_status": raw_result.get("processing_status"),
    }
    if day3_workflow is not None:
        nlp_metadata["day3_workflow"] = day3_workflow

    assistant_message = Message(
        conversation_id=conversation.id,
        sender="assistant",
        content=inference.reply_text,
        detected_intent=inference.intent,
        extracted_entities={"items": entities},
        nlp_metadata=nlp_metadata,
    )
    db.add(assistant_message)
    db.commit()
    db.refresh(assistant_message)
    db.refresh(conversation)

    return ChatTurnRead(
        conversation=conversation,
        user_message=user_message,
        assistant_message=assistant_message,
    )
