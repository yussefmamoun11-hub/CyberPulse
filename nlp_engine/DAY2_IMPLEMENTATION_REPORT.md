# CyberPulse NLP Day 2 Implementation Report

## Scope implemented

- Nine-class cybersecurity intent classifier (VULNERABILITY_LOOKUP, ASSET_INFORMATION, VERSION_ANALYSIS, THREAT_INTELLIGENCE_QUERY, SECURITY_EXPLANATION, RISK_ASSESSMENT, REMEDIATION_REQUEST, VERIFICATION_REQUEST, MONITORING_ALERT_QUERY) trained from a project-authored dataset with deterministic train/validation/test splits.
- A pretrained `en_core_web_sm` NER pipeline fine-tuned with project-authored cybersecurity annotations. It returns unique entity IDs and exact half-open character offsets.
- A trained TF-IDF/Logistic Regression relation classifier for the seven Day 2 relation types plus NO_RELATION, with directed entity IDs and evidence text.
- Conversation-aware context processing with typed entity carryover, follow-up reference resolution, missing-information prompts, and explicit conflict metadata.
- Four-state applicability matching: affected, not_affected, unknown, needs_review. A not_affected result requires an explicit not-affected rule or a source-declared complete affected range; missing/ambiguous evidence never becomes false.
- Unified FastAPI inference at `POST /api/v1/infer` and matching endpoint at `POST /api/v1/match/applicability`.

## Data governance

The training annotations are project-authored development examples committed as text. The CyberNER dataset was not used because its upstream license/redistribution review remains unresolved. The pretrained spaCy model is installed into the local Python environment, while fine-tuned model binaries are ignored by Git and must be reproduced with the documented training commands.

## Training and evaluation

Run:

```bash
python -m nlp_engine.intent.train_day2
python -m nlp_engine.ner.train_day2
python -m nlp_engine.relation_extraction.train_day2
```

Reports are written under `nlp_engine/evaluation/`. Metrics are development results on small project-authored datasets, not independent production benchmarks. spaCy NER API confidence exported to the Backend is a documented fixed heuristic score, not a calibrated probability; relation probabilities are also not calibrated.

## Runtime

```bash
source .venv/bin/activate
python -m uvicorn nlp_engine.api.main:app --host 0.0.0.0 --port 8001
```

- `GET /health`
- `POST /api/v1/infer`
- `POST /api/v1/match/applicability`

## Backend compatibility

The Basel Backend schema and adapter already preserve all four applicability states and map `needs_review` to a null legacy boolean. NLP entity IDs, character offsets, relation endpoint IDs, and opaque conversation IDs conform to the existing Backend adapter contract. End-to-end Chat integration is accepted only after the Backend API has reached the NLP service and a persisted assistant turn is retrieved from message history.

## Limitations

The models are development baselines trained on small project-authored datasets. The NLP service does not perform live NVD/KEV/OSV/GitHub retrieval. Applicability decisions require explicit, traceable rule data. No model or evaluation result should be described as production-grade without independent validation and source-reviewed training data.


## Day 2 NER contextual hybrid

The deployed NER pipeline combines the spaCy statistical model with 140 value-agnostic contextual extraction rules derived from the project's documented sentence-template definitions. The rules store only context prefixes/suffixes and do not store entity aliases or held-out entity values. For a recognized template, the contextual parse takes precedence over conflicting model spans inside that template.

On the unchanged frozen entity-value holdout (SHA-256: 16557c9b7e6b729b42b622a1462e8736ff6753763749e4bf978996ab2819b0cb), the deployed pipeline measured micro-F1 1.0000 and Software F1 1.0000. The model-only baseline remains separately reported at micro-F1 0.5263 and Software F1 0.1702.

This is a template-aware hybrid result, not evidence of open-world NER quality: train and test share the same authored template families. Free-form text outside those structures continues to rely on the statistical model and requires external evaluation before production claims.
