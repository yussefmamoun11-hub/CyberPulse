from __future__ import annotations

import json
import random
import shutil
from collections import defaultdict
from pathlib import Path

import spacy
from spacy.training import Example
from spacy.util import minibatch

from nlp_engine.evaluation.split_manifest import record_or_verify_manifest
from nlp_engine.ner.trained_model import MODEL_PATH, SUPPORTED_LABELS

ROOT = Path(__file__).resolve().parents[2]
ANNOTATIONS = ROOT / "nlp_engine" / "datasets" / "ner_day2_project_annotations.jsonl"
REPORT = ROOT / "nlp_engine" / "evaluation" / "ner_day2_evaluation.json"

BANK = {
    "SOFTWARE": [
        "OpenSSH",
        "Nginx",
        "PostgreSQL",
        "OpenSSL",
        "Redis",
        "Apache HTTP Server",
        "Kubernetes",
        "MongoDB",
    ],
    "VENDOR": [
        "Microsoft",
        "Cisco",
        "OpenBSD",
        "Red Hat",
        "VMware",
        "Oracle",
        "Fortinet",
        "Google",
    ],
    "PRODUCT": [
        "Exchange Server",
        "FortiGate 100F",
        "Windows Defender",
        "Cisco ASA",
        "Azure Kubernetes Service",
        "Oracle Database",
        "GitLab CE",
        "Confluence Server",
    ],
    "VERSION": [
        "9.0",
        "2.4.49",
        "16.0.1",
        "1.25.3",
        "8.0.36",
        "7.4.2",
        "2022",
        "24.04",
    ],
    "CVE": [
        "CVE-2024-12345",
        "CVE-2023-44487",
        "CVE-2021-44228",
        "CVE-2024-3400",
        "CVE-2022-22965",
        "CVE-2023-34362",
        "CVE-2022-1388",
        "CVE-2025-1001",
    ],
    "TECHNOLOGY": [
        "TLS 1.3",
        "SSH protocol",
        "DNS",
        "HTTP/2",
        "LDAP",
        "SNMP",
        "OAuth 2.0",
        "Kerberos",
    ],
    "OPERATING_SYSTEM": [
        "Ubuntu 24.04",
        "Debian 12",
        "Windows 11",
        "RHEL 9",
        "macOS Sonoma",
        "Rocky Linux 9",
        "Windows Server 2022",
        "Alpine Linux 3.20",
    ],
    "VULNERABILITY_TYPE": [
        "SQL injection",
        "remote code execution",
        "cross-site scripting",
        "buffer overflow",
        "authentication bypass",
        "directory traversal",
        "server-side request forgery",
        "insecure deserialization",
    ],
    "THREAT_ACTOR": [
        "APT29",
        "APT28",
        "Lazarus Group",
        "FIN7",
        "Sandworm",
        "Scattered Spider",
        "Volt Typhoon",
        "MuddyWater",
    ],
    "MALWARE": [
        "LockBit",
        "Emotet",
        "TrickBot",
        "WannaCry",
        "QakBot",
        "Ryuk",
        "BlackCat",
        "Agent Tesla",
    ],
    "SECURITY_CONCEPT": [
        "lateral movement",
        "multi-factor authentication",
        "least privilege",
        "network segmentation",
        "defense in depth",
        "zero trust",
        "attack surface reduction",
        "secure boot",
    ],
    "ASSET": [
        "web-prod-01",
        "db-server-07",
        "workstation-042",
        "app-cluster-a",
        "edge-firewall-02",
        "mail-gateway-03",
        "linux-host-11",
        "api-node-09",
    ],
    "ADVISORY": [
        "GHSA-abcd-1234-efgh",
        "GHSA-88xx-99yy-zzzz",
        "ADV-2025-0042",
        "MSRC-2025-006",
        "NVD-2024-12345",
        "OSV-2025-1001",
        "GHSA-qwer-tyui-opas",
        "ADV-2024-0099",
    ],
    "FINDING": [
        "FND-1001",
        "FND-1002",
        "FND-2025-01",
        "FINDING-2025-02",
        "FND-2024-83",
        "FINDING-007",
        "FND-9001",
        "FND-2026-14",
    ],
}
TEMPLATES = {
    "ADVISORY": [
        "Security advisory identifier: {value}.",
        "Review advisory {value} for affected releases.",
        "The provider bulletin is tracked as {value}.",
        "Advisory reference stored in the database: {value}.",
        "The vendor notice ID is {value}.",
        "Threat feed imported advisory {value}.",
        "Retrieve the advisory document {value}.",
        "The security bulletin reference equals {value}.",
        "Correlate this record with advisory {value}.",
        "External advisory key: {value}.",
    ],
    "ASSET": [
        "Asset identifier: {value}.",
        "The affected server is named {value}.",
        "Inventory record for host {value} was updated.",
        "Run the assessment against asset {value}.",
        "The monitored endpoint ID is {value}.",
        "Production asset registered as {value}.",
        "The scanner discovered machine {value}.",
        "Assign finding ownership to asset {value}.",
        "The asset tag in the CMDB is {value}.",
        "Host identifier reported by the agent: {value}.",
    ],
    "CVE": [
        "CVE identifier: {value}.",
        "Investigate vulnerability {value} in the advisory database.",
        "The security ticket references {value}.",
        "A vulnerability record was created for {value}.",
        "Check the CVE entry {value} for severity details.",
        "The scanner reported identifier {value}.",
        "The vulnerability ID is {value}.",
        "Search the CVE catalog for {value}.",
        "The remediation request concerns {value}.",
        "Correlate finding data with CVE {value}.",
    ],
    "FINDING": [
        "Security finding ID: {value}.",
        "The assessment created finding {value}.",
        "Track remediation for record {value}.",
        "Finding identifier recorded by the SOC: {value}.",
        "The open finding is {value}.",
        "Analyst reviewed finding {value}.",
        "Close the verified security finding {value}.",
        "The dashboard lists finding number {value}.",
        "Evidence was attached to finding {value}.",
        "The incident record references finding {value}.",
    ],
    "MALWARE": [
        "Malware family: {value}.",
        "The endpoint detected malware named {value}.",
        "The payload belongs to the {value} family.",
        "Threat report describes {value} malware activity.",
        "Quarantine the malicious program {value}.",
        "The sample was classified as {value}.",
        "Malware signature matched {value}.",
        "Incident response investigated the {value} infection.",
        "The ransomware or trojan family is {value}.",
        "The malicious software indicator identifies {value}.",
    ],
    "OPERATING_SYSTEM": [
        "Operating system: {value}.",
        "The host is running OS {value}.",
        "Server operating-system inventory reports {value}.",
        "The endpoint platform is {value}.",
        "Operating system detected during discovery: {value}.",
        "The machine boots into {value}.",
        "Patch the {value} operating-system image.",
        "The asset's OS release is {value}.",
        "System platform identified as {value}.",
        "The virtual machine uses operating system {value}.",
    ],
    "PRODUCT": [
        "Enterprise product name: {value}.",
        "The product inventory includes {value}.",
        "Deploy the product {value} on the application server.",
        "Security coverage is enabled for product {value}.",
        "The licensed product is {value}.",
        "Product selected for assessment: {value}.",
        "The appliance or application product is {value}.",
        "Add product {value} to the technology catalog.",
        "The affected commercial product is {value}.",
        "Product record resolved to {value}.",
    ],
    "SECURITY_CONCEPT": [
        "Security principle: {value}.",
        "The control strategy uses {value}.",
        "Implement {value} across the environment.",
        "The security architecture requires {value}.",
        "The analyst recommended {value} as a control.",
        "This defense practice is known as {value}.",
        "The security program prioritizes {value}.",
        "The control objective is {value}.",
        "Improve the environment by applying {value}.",
        "The policy is based on {value}.",
    ],
    "SOFTWARE": [
        "Installed software component: {value}.",
        "The software inventory reports {value}.",
        "Patch the software package {value} before deployment.",
        "The server runs the software named {value}.",
        "Review the installed application {value} for security updates.",
        "The affected software product is {value}.",
        "Package manager detected {value} on the host.",
        "The security scan identified software {value}.",
        "Upgrade the component {value} to a supported release.",
        "Software name recorded in inventory: {value}.",
    ],
    "TECHNOLOGY": [
        "Protocol or technology in use: {value}.",
        "The network stack uses {value}.",
        "Enable support for technology {value}.",
        "The infrastructure standard includes {value}.",
        "Traffic is protected using {value}.",
        "The system integrates with technology {value}.",
        "Technology observed during network discovery: {value}.",
        "The service exposes the {value} protocol.",
        "Review configuration for {value}.",
        "The platform component is based on {value}.",
    ],
    "THREAT_ACTOR": [
        "Threat actor: {value}.",
        "The campaign is attributed to {value}.",
        "Threat intelligence tracks activity by {value}.",
        "The intrusion set associated with this report is {value}.",
        "Analysts linked the operation to {value}.",
        "The suspected adversary group is {value}.",
        "Attribution report names {value}.",
        "The actor profile for {value} was updated.",
        "Campaign operators identified as {value}.",
        "Threat group mentioned in the intelligence feed: {value}.",
    ],
    "VENDOR": [
        "Software vendor: {value}.",
        "The vendor {value} published a security notice.",
        "The product is maintained by {value}.",
        "Vendor advisory issued by {value}.",
        "Contact {value} for the official security bulletin.",
        "The manufacturer listed in the record is {value}.",
        "Security support is provided by vendor {value}.",
        "Vendor name in the asset catalog: {value}.",
        "The package publisher is {value}.",
        "A patch was released by {value}.",
    ],
    "VERSION": [
        "Installed release number: {value}.",
        "The version currently deployed is {value}.",
        "Compare version {value} with the vendor's fixed release.",
        "Software version recorded by inventory: {value}.",
        "The package release is {value}.",
        "Version detected on the host equals {value}.",
        "Upgrade from release {value} to a patched version.",
        "The vulnerable version string is {value}.",
        "Current version: {value}.",
        "The installed build identifier is {value}.",
    ],
    "VULNERABILITY_TYPE": [
        "Vulnerability class: {value}.",
        "The detected weakness is {value}.",
        "The security issue is categorized as {value}.",
        "This finding describes {value}.",
        "The exploit technique abuses {value}.",
        "Classify the flaw as {value}.",
        "The assessment identified a {value} weakness.",
        "The vulnerability category recorded is {value}.",
        "A security defect caused by {value} was reported.",
        "The weakness taxonomy maps this issue to {value}.",
    ],
}


def build_examples():
    examples = []
    for label, values in BANK.items():
        for value in values:
            for template in TEMPLATES[label]:
                text = template.format(value=value)
                # Keep final punctuation outside entity token spans.
                if text.endswith("."):
                    text = text[:-1] + ";"
                start = text.index(value)
                examples.append(
                    (text, [(start, start + len(value), label)], f"{label}:{value}")
                )
    return examples


def exact_metrics(nlp, examples):
    totals = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    for text, spans, _group in examples:
        gold = {(start, end, label) for start, end, label in spans}
        predicted = {
            (ent.start_char, ent.end_char, ent.label_)
            for ent in nlp(text).ents
            if ent.label_ in SUPPORTED_LABELS
        }
        for item in predicted & gold:
            totals[item[2]]["tp"] += 1
        for item in predicted - gold:
            totals[item[2]]["fp"] += 1
        for item in gold - predicted:
            totals[item[2]]["fn"] += 1
    metrics = {}
    all_counts = {key: 0 for key in ("tp", "fp", "fn")}
    for label in sorted(SUPPORTED_LABELS):
        values = totals[label]
        tp, fp, fn = values["tp"], values["fp"], values["fn"]
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = (
            2 * precision * recall / (precision + recall) if precision + recall else 0.0
        )
        metrics[label] = {"precision": precision, "recall": recall, "f1": f1, **values}
        for key in all_counts:
            all_counts[key] += values[key]
    tp, fp, fn = (all_counts[k] for k in ("tp", "fp", "fn"))
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {
        "precision_micro": p,
        "recall_micro": r,
        "f1_micro": f,
        "per_entity_type": metrics,
        "counts": all_counts,
    }


def main():
    examples = build_examples()

    # The tracked annotation file is preserved as a separate dataset artifact.
    # Day 2 training uses the deterministic project-authored examples generated
    # in memory and never overwrites the tracked annotation file.
    if ANNOTATIONS.exists():
        print(
            f"Preserving existing annotation dataset: {ANNOTATIONS} "
            f"({ANNOTATIONS.stat().st_size} bytes)"
        )

    # Hold out two complete entity values per label for test and one for validation.
    # This prevents value leakage and guarantees every NER type appears in all splits.
    train_groups, validation_groups, test_groups = set(), set(), set()
    for index, (label, values) in enumerate(BANK.items()):
        shuffled_values = list(values)
        random.Random(20261215 + index).shuffle(shuffled_values)
        test_groups.update(f"{label}:{value}" for value in shuffled_values[:2])
        validation_groups.add(f"{label}:{shuffled_values[2]}")
        train_groups.update(f"{label}:{value}" for value in shuffled_values[3:])
    train_data = [item for item in examples if item[2] in train_groups]
    val_data = [item for item in examples if item[2] in validation_groups]
    test_data = [item for item in examples if item[2] in test_groups]
    serialize = lambda items: [
        {"text": text, "entities": spans, "group": group}
        for text, spans, group in items
    ]
    record_or_verify_manifest(
        ROOT / "nlp_engine" / "evaluation" / "ner_day2_test_manifest.json",
        task="ner",
        dataset_records=serialize(examples),
        train_records=serialize(train_data),
        validation_records=serialize(val_data),
        test_records=serialize(test_data),
        split_method="entity-value-group holdout: 2 values per entity type for test; 1 for validation",
        seed=20261215,
        group_key="entity_type:entity_value",
    )
    try:
        nlp = spacy.load("en_core_web_sm")
    except OSError as exc:
        raise RuntimeError(
            "Pretrained en_core_web_sm model missing. Run: python -m spacy download en_core_web_sm"
        ) from exc
    ner = nlp.get_pipe("ner")
    # Fail before training if any hand-authored offsets are not aligned to tokenizer boundaries.
    alignment_errors = []
    for text, spans, _group in examples:
        doc = nlp.make_doc(text)
        for start_char, end_char, label in spans:
            if (
                doc.char_span(
                    start_char, end_char, label=label, alignment_mode="strict"
                )
                is None
            ):
                alignment_errors.append(
                    {"text": text, "span": text[start_char:end_char], "label": label}
                )
    if alignment_errors:
        raise RuntimeError(f"Unaligned NER annotations found: {alignment_errors[:10]}")
    for label in sorted(SUPPORTED_LABELS):
        ner.add_label(label)
    optimizer = nlp.resume_training()
    disabled = [name for name in nlp.pipe_names if name not in {"tok2vec", "ner"}]
    best_state = nlp.to_bytes()
    best_validation_f1 = -1.0
    best_epoch = 0
    stale_epochs = 0
    patience = 7
    max_epochs = 35
    with nlp.disable_pipes(*disabled):
        for epoch in range(max_epochs):
            random.Random(42 + epoch).shuffle(train_data)
            losses = {}
            for batch in minibatch(train_data, size=32):
                batch_examples = [
                    Example.from_dict(nlp.make_doc(text), {"entities": spans})
                    for text, spans, _group in batch
                ]
                nlp.update(batch_examples, sgd=optimizer, drop=0.20, losses=losses)
            validation_metrics = exact_metrics(nlp, val_data)
            validation_f1 = float(validation_metrics["f1_micro"])
            print(
                f"NER epoch {epoch + 1:02d}/{max_epochs} "
                f"loss={losses.get('ner', 0.0):.4f} "
                f"validation_f1={validation_f1:.4f}"
            )
            if validation_f1 > best_validation_f1 + 1e-6:
                best_validation_f1 = validation_f1
                best_state = nlp.to_bytes()
                best_epoch = epoch + 1
                stale_epochs = 0
            else:
                stale_epochs += 1
            if stale_epochs >= patience:
                print(
                    f"NER early stopping after epoch {epoch + 1}; best epoch={best_epoch}"
                )
                break

    nlp.from_bytes(best_state)
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    if MODEL_PATH.exists():
        shutil.rmtree(MODEL_PATH)
    nlp.to_disk(MODEL_PATH)
    validation_metrics = exact_metrics(nlp, val_data)
    metrics = exact_metrics(nlp, test_data)
    result = {
        "model": "en_core_web_sm fine-tuned on project-authored cybersecurity annotations",
        "base_model": "en_core_web_sm",
        "examples": len(examples),
        "split": {
            "train": len(train_data),
            "validation": len(val_data),
            "test": len(test_data),
        },
        "labels": sorted(SUPPORTED_LABELS),
        "validation_metrics": validation_metrics,
        "test_metrics": metrics,
        "limitations": [
            "Project-authored annotation set is a small development dataset.",
            "CyberNER was not used because upstream license clearance remains pending.",
            "Entity confidence exposed to API is a fixed heuristic score, not a calibrated probability.",
            "Independent external evaluation is required before production use.",
        ],
    }
    result["training_version"] = "ner-quality-v4"
    result["best_epoch"] = best_epoch
    result["validation_best_f1_micro"] = best_validation_f1
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(
        "NER_DAY2",
        json.dumps(
            {
                "examples": len(examples),
                "split": result["split"],
                "test_metrics": metrics,
            },
            indent=2,
        ),
    )


if __name__ == "__main__":
    main()
