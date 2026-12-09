# CyberPulse NLP Dataset Decisions

## 1. Primary NER Dataset

**Name:** CyberNER - A Harmonized STIX Corpus for Cybersecurity NER

**Repository:**
https://github.com/ChammakhYasir/CyberNER

**Research Paper:**
https://arxiv.org/abs/2510.26499

**Purpose:**
Primary candidate for training and evaluating the CyberPulse
cybersecurity Named Entity Recognition pipeline.

**Source datasets:**
- CyNER
- DNRTI
- APTNER
- AttackER

**Label standard:**
STIX 2.1

**Published dataset statistics:**
- 23,477 sentences
- 609,922 tokens
- 57,300 entity mentions
- 21 unified entity types
- 43 BIO tags

## 2. License and Usage Status

**Status:** Pending verification.

The selected GitHub repository does not visibly expose a
LICENSE file at its root.

Before downloading for redistribution, modifying, or publishing
the dataset, verify:
- Dataset-specific license.
- Original licenses of all four source datasets.
- Redistribution and commercial-use permissions.
- Attribution requirements.

Do not redistribute dataset files until these checks are complete.

## 3. Data Preparation Requirements

Before training:
- Inspect the actual dataset files and formats.
- Verify available train, validation, and test splits.
- Inspect entity labels and BIO consistency.
- Check missing values and malformed records.
- Detect exact and near duplicates.
- Check source-level data leakage.
- Record label distribution and class imbalance.
- Preserve original source attribution.

## 4. Model Decision

The pretrained backbone is not finalized yet.

Model selection must consider:
- Dataset compatibility.
- Available hardware and memory.
- Fine-tuning feasibility.
- Entity-level Precision, Recall, and F1.
- Generalization to unseen cybersecurity text.

## 5. CyberPulse Decision

CyberNER is the selected primary NER dataset candidate.

This decision does not replace the other Day 1 tasks:
intent classification, relation extraction, preprocessing,
inference interfaces, context contracts, and vulnerability
matching contracts remain in scope.

## 6. Upstream Repository Audit

**Repository:** https://github.com/ChammakhYasir/CyberNER

### Findings

- The repository contains a combined STIX CSV dataset.
- The four source datasets are CyNER, DNRTI, APTNER, and Attacker.
- Dataset merging and BIO normalization are implemented in notebooks.
- Training creates train, validation, and test partitions at runtime.
- The inspected training path does not perform deduplication.
- Sentence IDs are made globally unique using source identifiers.
- Source-stratified random splitting is used.
- Some source labels are mapped to O; mappings require review.
- Source-specific test metrics are calculated.

### CyberPulse Data Quality Requirements

1. Deduplicate records before splitting.
2. Preserve source provenance.
3. Prevent sentence and document leakage.
4. Audit every source-to-STIX mapping.
5. Evaluate each source independently.
6. Include an unseen-source evaluation where feasible.
7. Verify all original dataset licenses before redistribution.

### Security Finding

An upstream notebook contains a hardcoded Hugging Face credential.
Do not copy or reuse it.
Treat it as exposed and notify the repository maintainer.

### Final Status

CyberNER remains the primary NER dataset candidate.
Dataset licensing and redistribution permissions remain pending.
The original upstream training pipeline will not be adopted without
independent data-quality and security validation.


## 7. Implemented preprocessing and split

The local preprocessing pipeline uses `STIX_Tag` as the unified target
label and groups records by `(Source, Sentence_ID)`.

The generated split is group-aware:
- Train: 16,433 groups.
- Validation: 3,522 groups.
- Test: 3,522 groups.

The generated report is `processed/ner_split_report.json`.
Generated split CSVs remain local and are excluded from version control.

Limitations remain: composite IDs are not verified document IDs,
sentence boundaries are reconstructed from standalone punctuation,
and redistribution is blocked pending upstream license verification.
