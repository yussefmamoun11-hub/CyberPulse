# CyberPulse Day 2 — Missing-Only Repair Handoff

Generated from the supplied source bundle and prior execution logs. This document deliberately does not repeat previously successful checks.

## Previously completed — do not rerun without a code change affecting them

- NLP unit suite: 73 passed.
- Backend tests against a disposable PostgreSQL instance: 6 passed; Alembic's initial migration passed.
- Live NLP HTTP endpoint: OpenAPI route check passed; two sequential inference requests passed and returned updated conversation context.
- The application source bundle was created without `.env`, `.git`, local databases, node_modules, model binaries or restricted raw dataset files.
- The One-Shot Backend rerun failure was a PostgreSQL readiness race (`the database system is starting up` before migrations), not a failed Backend assertion.

## Missing-only changes prepared in this patch

1. **Applicability matching:** missing installed version now returns `UNKNOWN`, not `NEEDS_REVIEW`. Added regression coverage for version boundaries, complete/incomplete ranges, explicit NOT_AFFECTED, vendor/product ambiguity, conflicting sources, multiple CVEs, semantic-version prereleases and invalid versions.
2. **Relation extraction:** fixed sentence splitting so decimal versions such as `9.0` and `1.2.3` remain inside a sentence. Added explicit directed relation tests, evidence-span checks, negative relation and input-mismatch coverage.
3. **Evaluation integrity:** adds SHA-256 manifests for the exact existing deterministic Intent, NER and Relation splits. Training scripts now refuse to retrain if the underlying frozen split changes. Freezing the existing splits does not retrain or replace any model.
4. **NER audit correctness:** adds a separate evaluator for the actual deployed NER wrapper. It reports statistical-model-only and wrapper/hybrid results separately and disqualifies a hybrid score from proving unseen-entity performance if literal aliases overlap held-out values.
5. **Browser persistence:** adds a real Playwright test and runner to Basel's Frontend worktree. It is only a test definition until run against live Frontend + Backend + PostgreSQL + NLP with a dedicated test account. It intentionally does not edit Frontend UI or package.json (which was already locally modified in the supplied Basel worktree).
6. **Gate report:** updates `docs/evaluation/DAY2_FINAL_GATE.json` from the recorded evidence while preserving unresolved blockers.

## Current honest status

- Intent: a reproducible 37-example held-out development evaluation is frozen and documented; it is small and validation accuracy is materially lower than test accuracy, so it is not a production benchmark.
- NER: **FAIL**. The actual held-out statistical model result is micro-F1 `0.5263` and SOFTWARE F1 `0.1702`, below the required `0.70` / `0.60`. The higher validation values must not be reported as test results. The deployed wrapper evaluator must also check for literal-alias leakage before any hybrid score can be considered.
- Relations: a working development baseline is tested, but its 16-example template holdout is too small and not template-family-disjoint for a production-quality claim.
- Multi-turn context: previously passed a live two-turn HTTP smoke test; not repeated by this patch.
- Four-state matching: targeted regression coverage is added for the four statuses and edge cases.
- Browser persistence: BLOCKED until the Playwright command is run against live services using a dedicated test account.
- GitHub handoff: BLOCKED until changes are reviewed, committed on the correct Yussef-owned remote branch and pushed without force. The local branch name and configured upstream differ; verify the intended destination before publishing.

## Scope protections

- Do not reset, clean, stash, rebase, switch branches, commit, push or force-push as part of applying this patch.
- Do not modify the existing Basel Frontend application source or its already-dirty `package.json`; only new E2E test/config files are added there.
- Do not retrain NER or overwrite model binaries as part of this patch.
- Do not claim `DAY2_READY: YES` while NER, real Browser E2E or GitHub handoff remain incomplete.

## Browser test command

From `/mnt/c/Users/user/CyberPulse/frontend`, after starting the existing Backend/PostgreSQL and NLP services and creating a dedicated test account:

```bash
E2E_EMAIL='dedicated-test-account@example.invalid' E2E_PASSWORD='...' bash e2e/run_chat_persistence_e2e.sh
```

The runner installs Playwright into `node_modules` only and leaves `package.json` / `package-lock.json` unchanged.
