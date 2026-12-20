from __future__ import annotations

import csv
import json
import random
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from nlp_engine.evaluation.split_manifest import record_or_verify_manifest

ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "nlp_engine" / "datasets" / "intent_day2.csv"
MODEL = ROOT / "nlp_engine" / "models" / "intent_day2.joblib"
CONFIG = ROOT / "nlp_engine" / "models" / "intent_day2_config.json"
REPORT = ROOT / "nlp_engine" / "evaluation" / "intent_day2_evaluation.json"

EXAMPLES = {
    "VULNERABILITY_LOOKUP": [
        "Look up CVE-2024-12345 and explain the vulnerability",
        "Find the details and severity for CVE-2023-44487",
        "Is CVE-2021-44228 a known security vulnerability",
        "Show the advisory information for this CVE",
        "Search the vulnerability database for a remote code execution flaw",
        "What is the CVSS score for this vulnerability",
        "Find known weaknesses affecting OpenSSL",
        "Retrieve the description and references for CVE-2024-3400",
        "Does a public advisory exist for this security flaw",
        "Give me the published details for this vulnerability",
        "Identify the CVE associated with this reported weakness",
        "Find the known exploit information for this CVE",
        "Look up the vulnerability affecting Apache HTTP Server",
        "Search advisories for this software security issue",
        "Which CVE describes the reported buffer overflow",
        "Retrieve vulnerability references for this product",
    ],
    "ASSET_INFORMATION": [
        "List my registered production assets",
        "Show the details of asset web-prod-01",
        "Which Linux servers are registered in inventory",
        "Display the technologies installed on my database server",
        "Find assets that use OpenSSH",
        "Show the hostname and criticality of my assets",
        "What software components are linked to this asset",
        "List my registered Windows workstations",
        "Retrieve asset inventory information",
        "Which applications belong to my infrastructure",
        "Show technologies associated with server db-server-07",
        "Find my assets by environment",
        "Display the registered asset information for the mail gateway",
        "Which assets have PostgreSQL installed",
        "Show the details of my network devices",
        "List all assets owned by my account",
    ],
    "VERSION_ANALYSIS": [
        "Analyze whether OpenSSH version 9.0 is inside the affected range",
        "Compare Apache version 2.4.49 with the vulnerable versions",
        "Is version 9.0 of OpenSSH affected by this advisory",
        "Check the installed version against the vendor fixed version",
        "Determine whether my software release is older than the patched release",
        "Analyze the version range for this CVE",
        "Does PostgreSQL 16.0.1 fall within the vulnerable version range",
        "Check whether Nginx 1.25.3 is within the affected range",
        "Compare my installed package version to the advisory range",
        "Is the installed version before the fixed release",
        "Evaluate the version boundaries listed by the vendor",
        "Check the product version compatibility with this CVE",
        "Determine if version 8.0.36 is included in the vulnerable range",
        "Analyze the exact software release against the CVE range",
        "Is my current OpenSSL version within the affected versions",
        "Review the version start and end conditions",
    ],
    "THREAT_INTELLIGENCE_QUERY": [
        "Find the latest intelligence about APT29",
        "Show indicators of compromise for this campaign",
        "Which threat actors target financial organizations",
        "Retrieve the latest CISA KEV additions",
        "Find malicious IP addresses linked to this malware",
        "What tactics does Lazarus Group use",
        "Search threat intelligence for LockBit activity",
        "Show current phishing campaign intelligence",
        "Find known command and control domains",
        "Which MITRE ATT&CK techniques are associated with this actor",
        "Retrieve threat reports about Emotet",
        "Find recent OSV security advisories",
        "Search GitHub Security Advisories for this package",
        "What are the latest exploited vulnerabilities in CISA KEV",
        "Find intelligence about malicious domains and hashes",
        "Show threat actor campaign information",
    ],
    "SECURITY_EXPLANATION": [
        "Explain how multi factor authentication improves security",
        "What is the difference between IDS and IPS",
        "Explain the purpose of network segmentation",
        "Describe how TLS protects data in transit",
        "What does the principle of least privilege mean",
        "Explain the CIA triad in cybersecurity",
        "How does a SIEM platform work",
        "Describe the purpose of endpoint detection and response",
        "Explain SQL injection in simple terms",
        "What is the difference between hashing and encryption",
        "Explain how DNS works from a security perspective",
        "What is zero trust architecture",
        "Describe the role of a SOC analyst",
        "Explain the meaning of CVSS severity",
        "How does secure boot work",
        "Explain the concept of defense in depth",
    ],
    "RISK_ASSESSMENT": [
        "Assess the risk of this critical vulnerability on my internet facing server",
        "Prioritize the most exposed assets",
        "Evaluate the security risk of the affected application",
        "Which findings represent the highest business risk",
        "Calculate the exposure priority for this asset",
        "Assess the potential impact of this vulnerability",
        "Identify high risk systems in my inventory",
        "Evaluate the severity and exploitability of this finding",
        "Rank assets by vulnerability exposure",
        "Determine whether this issue creates a critical operational risk",
        "Review the risk associated with an exposed database",
        "Prioritize remediation based on asset criticality",
        "Assess the risk from the known exploited vulnerability",
        "Which vulnerable assets should be addressed first",
        "Evaluate the impact of this security finding",
        "Identify systems with unacceptable security exposure",
    ],
    "REMEDIATION_REQUEST": [
        "How do I patch the vulnerable OpenSSH installation",
        "Give me steps to remediate this CVE",
        "Recommend a secure configuration for Apache",
        "How can I mitigate the SQL injection vulnerability",
        "Provide remediation guidance for this finding",
        "What should I change to fix the exposed service",
        "Show the vendor recommended patch steps",
        "How do I harden this Linux server",
        "Recommend firewall controls to mitigate this risk",
        "Give me a remediation plan for the affected asset",
        "How can I upgrade to the fixed software version",
        "What configuration changes reduce this attack surface",
        "Suggest a mitigation while the patch is unavailable",
        "Provide safe recovery steps after malware infection",
        "How should I remediate this security alert",
        "Recommend actions to close this vulnerability finding",
    ],
    "VERIFICATION_REQUEST": [
        "Verify whether the patch was successfully installed",
        "Confirm that OpenSSH is now running the fixed version",
        "Check whether the remediation is complete",
        "Validate that the vulnerability is no longer present",
        "Confirm the server configuration meets the security baseline",
        "Verify the finding after remediation",
        "Check whether the exposed port has been closed",
        "Confirm that the vulnerable package was upgraded",
        "Validate the evidence for this remediation",
        "Has the security fix been applied to the asset",
        "Verify that the malware persistence was removed",
        "Confirm the firewall rule is active",
        "Check whether the affected version is still installed",
        "Validate that the issue is resolved with evidence",
        "Verify the endpoint is clean after containment",
        "Confirm the remediation result for this finding",
    ],
    "MONITORING_ALERT_QUERY": [
        "Show the latest security alerts",
        "Which assets generated new vulnerability alerts",
        "List unacknowledged critical alerts",
        "Check the latest threat intelligence synchronization status",
        "Show recently detected findings",
        "Are there new vulnerabilities affecting my assets",
        "Display monitoring events from today",
        "Which alerts require analyst attention",
        "Show the status of NVD and CISA KEV feeds",
        "List newly disclosed CVEs relevant to my inventory",
        "Check whether any new high severity findings appeared",
        "Show recent alert acknowledgements",
        "Which monitored assets have new security events",
        "Display the current alert queue",
        "Are there pending vulnerability notifications",
        "Show monitoring activity for the registered servers",
    ],
}


def main() -> None:
    rows = [(text, label) for label, values in EXAMPLES.items() for text in values]
    legacy_label_map = {
        "vulnerability_lookup": "VULNERABILITY_LOOKUP",
        "threat_intelligence": "THREAT_INTELLIGENCE_QUERY",
        "general_cybersecurity": "SECURITY_EXPLANATION",
    }
    legacy_overrides = {
        "My computer is showing suspicious network activity": "MONITORING_ALERT_QUERY",
        "What should I do after detecting a malware infection?": "REMEDIATION_REQUEST",
        "How can I investigate a suspected account compromise?": "RISK_ASSESSMENT",
        "Help me respond to a ransomware incident": "REMEDIATION_REQUEST",
        "What steps should an analyst take after a security alert?": "MONITORING_ALERT_QUERY",
        "How do I contain a compromised endpoint?": "REMEDIATION_REQUEST",
        "Investigate unusual login attempts on my server": "RISK_ASSESSMENT",
        "What evidence should I collect during an incident?": "RISK_ASSESSMENT",
        "How can I secure SSH on my Linux server?": "REMEDIATION_REQUEST",
        "Recommend firewall rules for a secure network": "REMEDIATION_REQUEST",
        "What are the best practices for password security?": "SECURITY_EXPLANATION",
        "How should I harden a Windows workstation?": "REMEDIATION_REQUEST",
        "How can I protect my application from SQL injection?": "REMEDIATION_REQUEST",
        "Explain secure configuration for a web server": "SECURITY_EXPLANATION",
        "What security controls should I enable on my router?": "REMEDIATION_REQUEST",
        "How do I reduce the attack surface of my system?": "REMEDIATION_REQUEST",
    }
    legacy_path = ROOT / "nlp_engine" / "datasets" / "intent_seed.csv"
    legacy_count = 0
    with legacy_path.open("r", encoding="utf-8-sig", newline="") as legacy_file:
        for row in csv.DictReader(legacy_file):
            legacy_text = (row.get("text") or "").strip()
            legacy_label = (row.get("intent") or "").strip()
            mapped = legacy_overrides.get(
                legacy_text, legacy_label_map.get(legacy_label)
            )
            if not legacy_text or mapped is None:
                raise ValueError(
                    f"Day 1 intent example requires explicit review: {legacy_text!r} / {legacy_label!r}"
                )
            rows.append((legacy_text, mapped))
            legacy_count += 1
    if set(EXAMPLES) != {
        "VULNERABILITY_LOOKUP",
        "ASSET_INFORMATION",
        "VERSION_ANALYSIS",
        "THREAT_INTELLIGENCE_QUERY",
        "SECURITY_EXPLANATION",
        "RISK_ASSESSMENT",
        "REMEDIATION_REQUEST",
        "VERIFICATION_REQUEST",
        "MONITORING_ALERT_QUERY",
    }:
        raise RuntimeError("Day 2 intent taxonomy mismatch")
    if len({text.casefold() for text, _ in rows}) != len(rows):
        raise RuntimeError("Duplicate intent examples detected")
    random.Random(42).shuffle(rows)
    DATASET.parent.mkdir(parents=True, exist_ok=True)
    with DATASET.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["text", "intent"])
        writer.writerows(rows)

    texts = [x[0] for x in rows]
    labels = [x[1] for x in rows]
    train_val_x, test_x, train_val_y, test_y = train_test_split(
        texts, labels, test_size=0.20, random_state=42, stratify=labels
    )
    train_x, val_x, train_y, val_y = train_test_split(
        train_val_x,
        train_val_y,
        test_size=0.1875,
        random_state=43,
        stratify=train_val_y,
    )
    record_or_verify_manifest(
        ROOT / "nlp_engine" / "evaluation" / "intent_day2_test_manifest.json",
        task="intent",
        dataset_records=[{"text": x, "intent": y} for x, y in rows],
        train_records=[{"text": x, "intent": y} for x, y in zip(train_x, train_y)],
        validation_records=[{"text": x, "intent": y} for x, y in zip(val_x, val_y)],
        test_records=[{"text": x, "intent": y} for x, y in zip(test_x, test_y)],
        split_method="stratified train_test_split: test_size=.20 seed=42; validation_size=.1875 seed=43",
        seed=42,
        group_key=None,
    )
    model = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    strip_accents="unicode",
                    ngram_range=(1, 2),
                    min_df=1,
                    sublinear_tf=True,
                    max_features=30000,
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    max_iter=2500, class_weight="balanced", C=2.0, random_state=42
                ),
            ),
        ]
    )
    model.fit(train_x, train_y)
    val_predictions = model.predict(val_x)
    # The confidence gate is intentionally conservative and is documented as uncalibrated.
    test_predictions = model.predict(test_x)
    report = classification_report(
        test_y, test_predictions, output_dict=True, zero_division=0
    )
    labels_sorted = sorted(set(labels))
    result = {
        "dataset": "project-authored cybersecurity intent examples",
        "examples": len(rows),
        "legacy_examples_included": legacy_count,
        "classes": labels_sorted,
        "split": {"train": len(train_x), "validation": len(val_x), "test": len(test_x)},
        "accuracy": accuracy_score(test_y, test_predictions),
        "precision_macro": precision_score(
            test_y, test_predictions, average="macro", zero_division=0
        ),
        "recall_macro": recall_score(
            test_y, test_predictions, average="macro", zero_division=0
        ),
        "macro_f1": f1_score(
            test_y, test_predictions, average="macro", zero_division=0
        ),
        "validation_accuracy": accuracy_score(val_y, val_predictions),
        "per_class": report,
        "confusion_matrix": confusion_matrix(
            test_y, test_predictions, labels=labels_sorted
        ).tolist(),
        "class_order": labels_sorted,
        "day1_comparison": {"accuracy": 0.475, "macro_f1": 0.48289592760180994},
        "limitations": [
            "Project-authored development dataset, not an independent production benchmark.",
            "Confidence values are not calibrated probabilities.",
            "UNKNOWN uses an out-of-domain vocabulary guard plus a minimum score.",
        ],
    }
    MODEL.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL)
    CONFIG.write_text(
        json.dumps({"min_confidence": 0.18, "classes": labels_sorted}, indent=2),
        encoding="utf-8",
    )
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(
        "INTENT_DAY2",
        json.dumps(
            {
                k: result[k]
                for k in (
                    "examples",
                    "split",
                    "accuracy",
                    "macro_f1",
                    "validation_accuracy",
                )
            },
            indent=2,
        ),
    )


if __name__ == "__main__":
    main()
