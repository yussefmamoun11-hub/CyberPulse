# CyberPulse NLP — Day 3 Closeout

## Implemented in the NLP-owned branch

- Intent, NER, relation extraction, conversation context, and FastAPI inference remain composed in the existing pipeline.
- Entity identity comparison uses Unicode NFKC normalization and conservative separator normalization; this does not invent product aliases.
- Follow-up context resolution recognizes possessive references such as `its` and reuses only entity types that are not marked ambiguous.
- The inference endpoint asks for minimum missing inputs for vulnerability lookup, version analysis, asset information, risk assessment, remediation, and verification requests.
- The NLP response explicitly distinguishes extraction/classification from live threat-intelligence retrieval, remediation execution, and operational verification.
- Applicability stays evidence-gated and four-state: `affected`, `not_affected`, `unknown`, `needs_review`.
- Regression tests cover input gating, context carryover/ambiguity, normalization, NER offsets, relation extraction, and query-vs-assertion safety.

## Runtime and acceptance

```bash
source .venv-day3/bin/activate
python -m compileall -q nlp_engine
python -m pytest -q nlp_engine/tests
python -m uvicorn nlp_engine.api.main:app --host 0.0.0.0 --port 8001
```

Health: `GET /health`
Inference: `POST /api/v1/infer`
Applicability: `POST /api/v1/match/applicability`

## Explicit ownership boundary / not claimed

- This NLP service does not itself retrieve live NVD, CISA KEV, OSV, or GitHub Advisory data.
- It does not execute remediation or verify a real host/patch/control. Those results must come from Backend/platform services and be passed as explicit evidence.
- Model scores are development metrics on project-authored or template-based data, not independent production benchmarks. Do not claim open-world NER or production-grade accuracy from the current tests.
- The shared Day 1 integration decision record still needs its applicability state wording synchronized by the Backend owner; this branch updates only `nlp_engine/INTEGRATION_CONTRACT.md`.
