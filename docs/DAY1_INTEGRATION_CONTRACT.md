# Day 1 NLP ↔ Backend integration contract

## Applicability
Canonical NLP state is `affected | not_affected | unknown`. `unknown` means
there is insufficient evidence and MUST NOT be coerced to either boolean.
The Backend retains `is_applicable` as a nullable legacy compatibility field
and adds `applicability_status` as the canonical three-state field.

## NER
NLP `entity_type/text/start_char/end_char/confidence` maps to Backend
`label/value/start/end/confidence`.

## Relations
NLP relations refer to entity IDs. The adapter resolves IDs against the NER
result and maps subject/relation/object to Backend head/relation/tail. Unknown
entity IDs are rejected; evidence is retained in adapter output metadata.

## Context
NLP conversation IDs are strings while Backend conversation IDs are integers.
They are not cast implicitly. The caller must supply the persisted Backend
conversation ID and may pass the NLP conversation ID separately as metadata.

## Scope
This contract and tested adapter are a typed integration boundary. They do
not claim that a trained NER/relation model or a production inference endpoint
is deployed; those runtime components are separate deliverables.
