# CyberPulse NLP Engine

The NLP Engine is the NLP-owned package of CyberPulse.

## Scope

- Cybersecurity intent classification baseline.
- CyberNER dataset preparation utilities.
- NER output schema and inference contract.
- Relation extraction schema and inference contract.
- Conversation context contract.
- Vulnerability applicability matching contracts.
- Unit tests and preliminary intent evaluation.

## Environment

- Python 3.12
- scikit-learn
- pandas / NumPy
- Pydantic 2
- PyYAML
- Joblib
- pytest
- Ruff

Install dependencies from the repository's NLP requirements file:

```bash
python -m pip install -r nlp_engine/requirements.txt
```

Run tests:

```bash
python -m pytest nlp_engine/tests -v
```

Train the intent baseline:

```bash
python -m nlp_engine.intent.train
```

Evaluate the intent baseline:

```bash
python -m nlp_engine.evaluation.intent_evaluation
```

## Initial Intent Classifier

The initial baseline uses:

- TF-IDF features.
- Unigram and bigram features.
- Logistic Regression.
- Five initial intent categories.

The seed dataset contains 40 manually authored examples.

Preliminary five-fold stratified cross-validation:

| Metric | Result |
|---|---:|
| Accuracy | 0.4750 |
| Macro F1 | 0.4829 |

These results are preliminary. The seed dataset is small and is not an independent production evaluation dataset.

## CyberNER Dataset

CyberNER is the selected primary NER dataset candidate.

The original dataset is kept separate from processed output.

Important:
- Dataset licensing and source-level redistribution permissions remain under review.
- The processed copy includes structural BIO repairs.
- BIO repairs do not establish semantic annotation correctness.
- Source/Sentence_ID groups must not automatically be assumed to be individual sentences.
- Document-aware splitting and sentence reconstruction remain future work.

Do not redistribute the raw or processed CyberNER dataset until licensing is verified.

## Current Limitations

- No fine-tuned NER model is delivered in Day 1.
- No trained relation extraction model is delivered in Day 1.
- Vulnerability matching currently defines data contracts, not a matching engine.
- Conversation context currently defines data contracts, not a conversation manager.
- Intent baseline requires a larger, independently evaluated dataset.

## Ownership

This package is maintained on the `yussef/nlp-engineering` branch.

The NLP Engine work must remain isolated from Basel's `backend/` and `frontend/` ownership.


## CyberNER preprocessing status

The current local preprocessing run generated 24,853 segments from
609,922 tokens and 23,477 composite `(Source, Sentence_ID)` groups.

The data was split using group-aware splitting:
- Train: 16,433 groups, 426,914 tokens.
- Validation: 3,522 groups, 93,364 tokens.
- Test: 3,522 groups, 89,644 tokens.

The split CSV files are generated local artifacts and are excluded from Git.
The JSON report is retained as reproducibility metadata.

Important limitations:
- Composite IDs are grouping units, not verified document identifiers.
- Sentence segmentation uses standalone punctuation tokens outside entities.
- CyberNER redistribution remains blocked pending verification of all
  upstream source licenses.
- This pipeline does not establish semantic annotation correctness.

## Backend integration

See [INTEGRATION_CONTRACT.md](INTEGRATION_CONTRACT.md) for the field-level contract differences and Day 2 acceptance checks. API integration is not delivered in Day 1.

## Day 2 inference baseline

Day 2 adds a FastAPI inference service, deterministic rule-based NER and relation extraction, bounded conversation context management, and evidence-backed version matching. These are engineering baselines, not claims of fine-tuned NER/RE model quality. The intent classifier still uses the small Day 1 seed dataset. See `DAY2_IMPLEMENTATION_REPORT.md` for limitations.

## Day 2 trained models

Train the reproducible Day 2 models before starting the API:

```bash
python -m spacy download en_core_web_sm
python -m nlp_engine.intent.train_day2
python -m nlp_engine.ner.train_day2
python -m nlp_engine.relation_extraction.train_day2
```

Model binaries are local ignored artifacts; the annotation datasets and training code are tracked. CyberNER was not used pending license clearance. See `DAY2_IMPLEMENTATION_REPORT.md`.
