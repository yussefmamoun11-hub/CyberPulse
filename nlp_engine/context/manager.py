from __future__ import annotations

import re

from nlp_engine.context.schema import ConversationContext, ConversationMessage

REFERENCE_RE = re.compile(
    r"\b(it|its|they|them|their|these|those|this|that|the same product|the same version|"
    r"the same asset|the same software|the same component|this product|that product|"
    r"this asset|that asset|this software|that software|this component|that component)\b",
    re.IGNORECASE,
)
CORRECTION_RE = re.compile(
    r"\b(actually|instead|correction|rather than|i meant|meant to say)\b", re.IGNORECASE
)
ALTERNATIVE_RE = re.compile(
    r"\b(or|either|maybe|perhaps|not sure|could be)\b", re.IGNORECASE
)


class ConversationContextManager:
    """Resolves safe follow-up references and carries typed entities forward."""

    def __init__(self, max_messages: int = 30, max_active_entities: int = 50):
        if max_messages < 2 or max_active_entities < 1:
            raise ValueError("Context limits must be positive")
        self.max_messages = max_messages
        self.max_active_entities = max_active_entities

    def enrich_for_intent(
        self, text: str, context: ConversationContext
    ) -> tuple[str, list[dict]]:
        previous = context.metadata.get("last_entities", [])
        if not isinstance(previous, list):
            previous = []
        ambiguous = set(context.metadata.get("ambiguous_entity_types", []))
        resolved = (
            [
                item
                for item in previous
                if isinstance(item, dict) and item.get("entity_type") not in ambiguous
            ]
            if REFERENCE_RE.search(text)
            else []
        )
        if not resolved:
            return text, []
        hints = "; ".join(
            f"{item.get('entity_type', 'ENTITY')}={item.get('text', '')}"
            for item in resolved
        )
        if not hints:
            return text, []
        return f"{text}\nPreviously discussed context: {hints}", resolved

    def update(
        self,
        context: ConversationContext,
        *,
        user_text: str,
        assistant_text: str,
        intent: str,
        model_id: str,
        entities: list[dict] | None = None,
        active_entities: list[str] | None = None,
        missing_information: list[str] | None = None,
    ) -> ConversationContext:
        if not context.conversation_id.strip():
            raise ValueError("Opaque NLP conversation ID is required")
        messages = [item.model_dump() for item in context.messages]
        if (
            not messages
            or messages[-1]["role"] != "user"
            or messages[-1]["content"] != user_text
        ):
            messages.append({"role": "user", "content": user_text})
        messages.append({"role": "assistant", "content": assistant_text})

        old = context.metadata.get("last_entities", [])
        old = (
            [item for item in old if isinstance(item, dict)]
            if isinstance(old, list)
            else []
        )
        current = [item for item in (entities or []) if isinstance(item, dict)]
        merged = list(old)
        conflicts = []
        correction = bool(CORRECTION_RE.search(user_text))
        alternative = bool(ALTERNATIVE_RE.search(user_text))
        ambiguous_types = set(context.metadata.get("ambiguous_entity_types", []))
        for item in current:
            label = item.get("entity_type")
            if not label:
                continue
            same_type = [entry for entry in merged if entry.get("entity_type") == label]
            # An explicit correction must win even when the corrected-to entity
            # is already present from an earlier ambiguous turn. Handle this
            # before the same_text fast path so stale ambiguity is always cleared.
            if same_type and correction:
                conflicts.append(
                    {
                        "entity_type": label,
                        "previous": [entry.get("text") for entry in same_type],
                        "current": item.get("text"),
                        "resolution": "explicit_correction",
                    }
                )
                merged = [
                    entry for entry in merged if entry.get("entity_type") != label
                ]
                merged.append(item)
                ambiguous_types.discard(label)
                continue
            same_text = next(
                (entry for entry in same_type if entry.get("text") == item.get("text")),
                None,
            )
            if same_text:
                merged = [item if entry is same_text else entry for entry in merged]
                continue
            if same_type and alternative:
                conflicts.append(
                    {
                        "entity_type": label,
                        "previous": [entry.get("text") for entry in same_type],
                        "current": item.get("text"),
                        "resolution": "needs_review",
                    }
                )
                merged.append(item)
                ambiguous_types.add(label)
            else:
                # Multiple products/assets may be mentioned intentionally.
                merged.append(item)
        merged = list(
            {
                (entry.get("entity_type"), entry.get("text")): entry for entry in merged
            }.values()
        )[-self.max_active_entities :]

        metadata = dict(context.metadata)
        metadata["ambiguous_entity_types"] = sorted(ambiguous_types)
        metadata["last_intent"] = intent
        metadata["last_model_id"] = model_id
        metadata["last_entities"] = merged
        metadata["missing_information"] = list(missing_information or [])
        metadata["context_conflicts"] = conflicts
        metadata["correction_detected"] = correction
        active = list(
            dict.fromkeys(
                [
                    *(context.active_entities or []),
                    *(active_entities or []),
                    *(item.get("text", "") for item in current),
                ]
            )
        )
        active = [item for item in active if item][-self.max_active_entities :]
        return ConversationContext(
            conversation_id=context.conversation_id,
            messages=[
                ConversationMessage(**item) for item in messages[-self.max_messages :]
            ],
            active_entities=active,
            metadata=metadata,
        )
