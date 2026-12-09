# NLP ↔ Backend Integration Contract (Day 1)

This document records the field-level differences found in the supplied Day 1 snapshots. It is a coordination contract, not an implemented API adapter. No backend-owned file is changed here.

## 1. NER entities

| Meaning | NLP contract | Backend schema | Proposed integration mapping |
|---|---|---|---|
| Entity type | `entity_type` | `label` | `label = entity_type` |
| Mention text | `text` | `value` | `value = text` |
| Start offset | `start_char` | `start` | `start = start_char` |
| End offset | `end_char` | `end` | `end = end_char` |
| Confidence | `confidence` | `confidence` | same |

Offsets are character offsets into the exact original input string. Do not convert them to token offsets. Keep `entity_id` in backend `extracted_entities`/metadata if relation extraction will run downstream; the current backend `ExtractedEntity` schema has no entity ID field.

## 2. Relations

| Meaning | NLP contract | Backend schema |
|---|---|---|
| Subject | `subject_entity_id` | `head` |
| Relation type | `relation_type` | `relation` |
| Object | `object_entity_id` | `tail` |
| Confidence | `confidence` | `confidence` |

**Blocking semantic difference:** NLP relation endpoints are entity IDs, while the backend schema names them `head` and `tail` without specifying whether those values are IDs or surface strings. Confirm that backend stores entity IDs before mapping. Do not replace IDs with entity text without an explicit decision.

## 3. Conversation context

NLP `ConversationContext`:
- required string `conversation_id`
- ordered `messages` with `user` / `assistant` / `system` roles
- `active_entities: list[str]`
- `metadata: dict[str, str]`

Backend `ConversationContext`:
- optional integer `active_asset_id`, `active_finding_id`
- optional string `active_cve_id`, `last_intent`
- `metadata: dict[str, Any]`

These are different models, not aliases. The backend representation currently has no message history or active entity list, and its conversation ID is a database integer outside the context object. Day 2 must decide whether to extend the backend schema, introduce a dedicated nested NLP context field, or define an explicit lossy projection. Do not silently coerce the string NLP conversation ID to an integer.

## 4. Vulnerability applicability

NLP result status is `affected | not_affected | unknown`.
Backend `MatchedVulnerabilityItem.is_applicable` is a required boolean.

A boolean cannot represent all three NLP states. In particular, `unknown` must not map to `false`, because that would incorrectly mean not affected. Recommended backend change: add a three-state `status` field and retain `is_applicable` only as a derived compatibility field when status is known, or make it optional and document its semantics. Basel must approve the schema change before API integration.

Other field mapping candidates:
- `vulnerability_id` ↔ `cve_id` (confirm identifier semantics).
- `confidence` ↔ `confidence_score`.
- `explanation` ↔ `reason`.
- NLP `component.product_name`/`version` need a confirmed backend mapping to `technology_name`/`version`.

## 5. Integration acceptance checks for Day 2

Before calling the integration complete:
1. Basel and Yussef approve the conversation-context representation.
2. Backend relation endpoint semantics are confirmed as entity IDs.
3. Vulnerability applicability preserves the `unknown` state end-to-end.
4. NER offsets are round-trip tested against the original input text.
5. Add contract tests for all accepted mappings and rejected ambiguous states.
6. Keep backend and NLP ownership changes on their respective branches and review through the agreed PR process.

## 6. Scope boundary

The Day 1 NLP schemas and validators are implemented. This document does not claim that a backend endpoint, adapter, database persistence path, or frontend integration exists.
