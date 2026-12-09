# CyberPulse Dataset License Review

**Review date:** 2026-12-09  
**Decision:** **NOT CLEARED FOR REDISTRIBUTION**  
**Scope:** Publicly visible upstream repository and record metadata reviewed for the CyberNER candidate and its four named source datasets. This is a factual release review, not legal advice.

## Executive decision

No raw, processed, derived, or redistributed model artifacts from the CyberNER corpus are approved for publication from this project at this time. Public availability or a downloadable file is not, by itself, a redistribution license. The combined corpus inherits source-rights questions from its component datasets; a repository-level software license is not automatically treated as proof that every third-party dataset in a combined corpus is cleared.

| Dataset | Upstream source inspected | License evidence found | Release decision |
|---|---|---|---|
| CyberNER combined corpus | [ChammakhYasir/CyberNER](https://github.com/ChammakhYasir/CyberNER) | The repository root exposes README, dataset, notebooks, and scripts; no root LICENSE file was present in the inspected repository listing. The README identifies the corpus as harmonized from CyNER, DNRTI, APTNER, and Attacker. | **Not verified. Do not redistribute.** |
| CyNER | [aiforsec/CyNER](https://github.com/aiforsec/CyNER) | A repository-level [MIT License](https://github.com/aiforsec/CyNER/blob/main/LICENSE.txt) is present. The inspected repository also contains a dataset directory, but the inspected material does not separately document the rights/provenance of every data item or establish rights for the combined CyberNER derivative. | **Partially documented; dataset scope and upstream rights still require confirmation. Do not treat this as clearance for CyberNER.** |
| DNRTI | [SCreaMxp/DNRTI repository candidate](https://github.com/SCreaMxp/DNRTI-A-Large-scale-Dataset-for-Named-Entity-Recognition-in-Threat-Intelligence) | The inspected repository exposes a compressed dataset and a minimal README; no LICENSE file was present in the inspected root listing. The exact relationship/version used in the CyberNER build still needs confirmation. | **Not verified. Do not redistribute.** |
| APTNER | [wangxuren/APTNER](https://github.com/wangxuren/APTNER) | The inspected repository exposes train/dev/test files and a README asking users to cite the paper; no LICENSE file was present in the inspected root listing. Citation instructions are not a data redistribution license. | **Not verified. Do not redistribute.** |
| AttackER | [Zenodo record 10276922](https://zenodo.org/records/10276922) and [dataset paper](https://arxiv.org/abs/2408.05149) | The paper identifies the dataset and links the Zenodo record. The public record metadata inspected for this review did not provide a Rights/license value that could be independently recorded here. Do not infer a license from the host platform's defaults. | **Not verified. Do not redistribute.** |

## Evidence and limitations

- The CyberNER project README describes the harmonized corpus as combining CyNER, DNRTI, APTNER, and Attacker. The associated paper also identifies these four source datasets.
- The CyNER repository has a root MIT license file. That is recorded as repository-level evidence only; it is not used to approve the combined corpus or to override licenses/rights in material originating elsewhere.
- The DNRTI and APTNER source repositories inspected did not expose a root LICENSE file. The absence of a license file is not permission to copy or redistribute.
- AttackER's paper identifies Zenodo record [10.5281/zenodo.10276922](https://doi.org/10.5281/zenodo.10276922). The rights field for that specific record must be checked directly before its data are cleared.
- A license for the CyberNER source code, if one is later found, must be recorded separately from the license for the dataset files.

## Release controls

Until the status is updated with primary-source evidence and an approved rights decision:

1. Keep raw source datasets and processed copies outside Git.
2. Do not upload derived CSV/JSON/CoNLL corpora or dataset samples that reproduce source records.
3. Do not publish trained model weights/checkpoints derived from these sources as a cleared artifact.
4. Keep only project code, schemas, non-infringing synthetic fixtures, and aggregate metadata that do not reproduce restricted source content.
5. Record each source's exact version, original URL, license URL/text, license identifier, attribution, redistribution permission, and commercial-use permission before changing its status.

## Required evidence to clear a source

A source may be marked cleared only after its authoritative owner/publisher provides an explicit applicable license or written permission that covers the exact dataset files and intended use. The review must preserve the evidence URL, the license version/date, attribution conditions, redistribution conditions, and any non-commercial/share-alike restrictions. For the combined CyberNER corpus, every included source must be cleared and the corpus authors' rights over their harmonization/annotations must also be established.

**Final status:** The release gate remains closed. This is an intentional, verified safe decision, not a claim that the licenses have been resolved.
