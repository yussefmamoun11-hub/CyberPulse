# CyberPulse Day 1 NLP ↔ Backend Integration Contract

**Status:** Agreed implementation contract  
**Reviewed:** 2026-12-09  
**Ownership:** NLP changes stay on `yussef/nlp-engineering`; Backend changes stay on `basel/platform-engineering`. This contract is copied to both branches so each team works from the same rules. It does not require merging the branches.

## 1. NER entity mapping

The NLP source entity is:

- `entity_id`: stable identifier for this entity mention within the inference result.
- `text`: exact surface text.
- `entity_type`: NLP entity label.
- `start_char` / `end_char`: half-open character offsets into the exact original input string.
- `confidence`: value from 0.0 through 1.0.

The Backend `ExtractedEntity` representation preserves the identifier and maps the corresponding fields as follows:

| NLP | Backend |
|---|---|
| `entity_id` | `entity_id` |
| `entity_type` | `label` |
| `text` | `value` |
| `start_char` | `start` |
| `end_char` | `end` |
| `confidence` | `confidence` |

Offsets remain character offsets; they must not be converted to token offsets. The adapter validates that the offsets are in range and that the selected substring equals the entity text. Entity IDs must be unique within one NER result.

## 2. Relation mapping and entity identity

The NLP relation uses `relation_id`, `subject_entity_id`, `relation_type`, `object_entity_id`, `confidence`, and `evidence`.

For backward compatibility, Backend `head` and `tail` continue to contain the resolved entity surface text. They are display values, not stable identifiers. The Backend relation also carries:

- `relation_id` — source relation identity.
- `head_entity_id` — the original `subject_entity_id`.
- `tail_entity_id` — the original `object_entity_id`.

The ID fields are the authoritative relationship references. The adapter must reject a relation that refers to an entity ID absent from its NER result, and it must reject NER/relation results whose original input texts differ. Do not silently replace or discard IDs.

## 3. Conversation context mapping

There are two different identifiers and they must stay distinct:

- `NLPInferenceRequest.conversation_id` is the nullable integer primary key of the persisted Backend conversation.
- `ConversationContext.nlp_conversation_id` is the nullable, opaque string identifier used by the NLP context contract.

No implicit string-to-integer or integer-to-string conversion is allowed. A caller that creates an NLP context must provide a non-empty `nlp_conversation_id`; it must not derive that value from the database primary key.

The Backend context carries the NLP context fields without loss:

| NLP context | Backend context |
|---|---|
| `conversation_id` | `nlp_conversation_id` |
| `messages[].role` | `messages[].role` |
| `messages[].content` | `messages[].content` |
| `active_entities` | `active_entities` |
| `metadata` | `metadata` |

Allowed message roles are `user`, `assistant`, and `system`. The Backend adapter function `map_conversation_context` builds the NLP-shaped payload and raises an error when the NLP identifier is missing or invalid. The database conversation ID remains a separate request field.

This is a transport/schema contract; it does not claim that a persistent conversation manager or a complete conversation API is implemented.

## 4. Vulnerability applicability

The canonical applicability state is `affected | not_affected | unknown`.

- `affected` maps to legacy `is_applicable = true`.
- `not_affected` maps to legacy `is_applicable = false`.
- `unknown` maps to legacy `is_applicable = null`.

The adapter and schema must reject conflicts. `unknown` must never be coerced to `false`.

## 5. Integration acceptance checks

Before calling the NLP ↔ Backend integration complete, tests must prove:

1. NER entity IDs, labels, exact text, confidence, and character offsets survive mapping.
2. Invalid offsets, duplicate entity IDs, unknown relation IDs, and mismatched source texts are rejected.
3. Relation IDs and both endpoint entity IDs survive mapping while `head`/`tail` remain display text.
4. Conversation messages, active entities, and metadata survive mapping; missing NLP conversation identifiers fail closed.
5. All three applicability states survive mapping and conflicting legacy booleans are rejected.

## 6. Runtime and release boundaries

Day 1 delivers typed schemas, a tested adapter, and this integration contract. It does not claim a trained production NER model, trained relation-extraction model, production vulnerability-matching engine, persistent conversation manager, or production NLP inference endpoint.

Dataset redistribution remains blocked until each underlying dataset's own rights and license have been verified. See [DATASET_LICENSE_REVIEW.md](DATASET_LICENSE_REVIEW.md).
