# CyberPulse — Day 1 NLP Handoff

## Ownership

- NLP Engine owner: Yussef
- Backend and frontend owner: Basel
- NLP branch: `yussef/nlp-engineering`

All Day 1 NLP implementation is scoped to `nlp_engine/`.

No backend or frontend implementation is included in this handoff.

## Delivered in Day 1

### Environment and package structure
- Ubuntu WSL Python environment configured.
- NLP dependencies installed.
- NLP package structure established.

### Dataset work
- CyberNER selected as the primary NER dataset candidate.
- Dataset downloaded locally for inspection.
- Dataset structure and label distributions audited.
- Structural BIO repair utility implemented.
- Original dataset preserved separately from processed output.
- Dataset license verification remains pending.

### Intent classification
- TF-IDF + Logistic Regression baseline implemented.
- Five initial intent categories.
- 40 manually authored seed examples.
- Model training and serialization implemented.
- Five-fold stratified cross-validation implemented.

Preliminary evaluation:
- Accuracy: 0.4750
- Macro F1: 0.4829

These results are not production-quality claims.

### Contracts
- NER entity and result schemas.
- Relation extraction schemas.
- Conversation context schemas.
- Vulnerability matching input/output schemas.

### Inference interfaces
- NER predictor protocol.
- Relation extractor protocol.
- NER output validation.
- Relation reference validation.

### Tests
The Day 1 test suite currently contains 30 tests.
The latest observed run passed all 30 tests.

## Integration Guidance

Backend integration should consume the Pydantic contracts rather than depend on internal implementation details.

NER output uses character offsets:
- `start_char`
- `end_char`

Relation extraction references entities through:
- `subject_entity_id`
- `object_entity_id`

Conversation roles currently supported:
- `user`
- `assistant`
- `system`

Vulnerability matching status values:
- `affected`
- `not_affected`
- `unknown`

The `unknown` status must be used when evidence is insufficient.

## Not Delivered

The following must not be treated as completed functionality:

- Fine-tuned NER model.
- Trained relation extraction model.
- Production vulnerability matching engine.
- Persistent conversation manager.
- Backend API integration.
- Frontend integration.
- Production-grade intent classifier.

## Day 2 Boundary

Basel can begin backend/frontend Day 2 work independently.

Do not assume that NLP model training or production inference is complete.
Coordinate any API integration changes through the shared integration contract and PR review.

## Dataset and Model Artifacts

Do not commit:
- Raw CyberNER dataset.
- Processed CyberNER CSV.
- Generated Joblib model artifact.

Dataset redistribution permissions remain under review.
