# NLP ↔ Backend Integration Contract

This branch owns the NLP-side contract. The shared decision record is [../docs/DAY1_INTEGRATION_CONTRACT.md](../docs/DAY1_INTEGRATION_CONTRACT.md); the same document is copied to the Backend branch.

## Agreed mapping

- NER `entity_id` is a stable identifier within one inference result. Backend must preserve it as `ExtractedEntity.entity_id`.
- NER character offsets are half-open offsets into the exact original input string and must survive without token-offset conversion.
- NLP relation endpoints are IDs. Backend keeps the legacy `head` and `tail` surface-text fields for display and also carries `head_entity_id` and `tail_entity_id` as the authoritative references. `relation_id` is preserved.
- Backend database `conversation_id` is an integer primary key. NLP `ConversationContext.conversation_id` is an opaque string and maps only from Backend `ConversationContext.nlp_conversation_id`. They are never implicitly cast.
- Conversation message roles, message content, active entities, and metadata are carried without loss.
- Runtime applicability is four-state: `affected`, `not_affected`, `unknown`, and `needs_review`. `needs_review` is required for ambiguous identity, conflicting source rules, unsupported version ordering, or unsafe parsing. `unknown` is not equivalent to `not_affected`; neither state may be silently converted to a negative finding. The shared Day 1 decision record must be synchronized with this runtime contract by the Backend owner.

## NLP ownership boundary

Yussef's NLP implementation remains on `yussef/nlp-engineering` and within `nlp_engine/`. Backend-owned schemas and adapter implementation stay on `basel/platform-engineering`. Contract changes are synchronized by copying this agreed decision record; do not merge branch histories to synchronize documentation.

## Runtime boundary

This document defines a typed data contract. It does not claim trained production NER or relation models, a production matching engine, a persistent conversation manager, or a production inference endpoint.
