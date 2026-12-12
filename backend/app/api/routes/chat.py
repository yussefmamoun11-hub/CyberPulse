"""Persistent, user-scoped chat API backed by the external NLP service."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.conversations_and_actions import Conversation, Message
from app.models.identity_and_assets import User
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

    try:
        raw_result = nlp_client.infer(payload)
        inference = _validate_nlp_result(content, raw_result, context)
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
