from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

from nlp_engine.intent.build_domain_v3 import SCENARIOS as V3_SCENARIOS

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "nlp_engine/datasets/domain_v4.csv"

CYBER = "CYBERSECURITY"
OOD = "OUT_OF_DOMAIN"

NEW_SCENARIOS = {
    "cyber_ransomware_delivery": (CYBER, [
        "An employee opened a malicious email attachment and the workstation began encrypting shared files.",
        "A suspicious document attachment launched malware that is spreading across company endpoints.",
        "Several computers started encrypting files shortly after employees opened an unexpected email attachment.",
        "How should our incident response team investigate ransomware delivered through a malicious attachment?",
        "Endpoint alerts show that a downloaded attachment launched a process modifying files across network shares.",
        "A phishing attachment appears to have infected a workstation and triggered abnormal file encryption.",
    ]),
    "cyber_credential_log_exposure": (CYBER, [
        "Application debug logs are recording user passwords in plaintext.",
        "We discovered database credentials exposed in production application log files.",
        "How should we respond after finding authentication tokens in publicly accessible debug logs?",
        "Our developers accidentally logged session secrets during login requests.",
        "Sensitive API keys and passwords are being written to centralized application logs.",
        "How can exposed credentials in application logs put our production systems at risk?",
    ]),
    "cyber_malware_incident_response": (CYBER, [
        "Multiple endpoints show file encryption and unusual outbound connections after a suspicious attachment was opened.",
        "Our security team detected malware communicating with an unknown command and control server.",
        "A compromised workstation is encrypting documents and attempting to contact external infrastructure.",
        "What containment steps should we take after detecting suspicious malware activity across several endpoints?",
        "Endpoint telemetry shows an unknown process modifying files and disabling security controls.",
        "Several employees report ransom notes while monitoring detects unusual outbound network traffic.",
    ]),
    "cyber_security_event_analysis": (CYBER, [
        "How should we investigate repeated failed logins followed by a successful login from an unusual location?",
        "Our SIEM detected suspicious access to privileged accounts outside normal working hours.",
        "A production server is sending unexpected outbound traffic to an unfamiliar external address.",
        "Security logs show an account accessing sensitive records it does not normally use.",
        "We detected an unexpected privilege escalation event on a production application.",
        "What evidence should we collect when investigating suspicious authentication and access events?",
    ]),
    "ood_spreadsheet_access": (OOD, [
        "How can I give different coworkers viewer and editor access to a shared spreadsheet?",
        "Why does Excel prevent me from editing a protected worksheet?",
        "I need to let department managers edit only their own spreadsheet tabs.",
        "How do I change sharing permissions for a Google Sheets document?",
        "Can I protect spreadsheet formulas while allowing users to enter data?",
        "How can I manage read-only access for a shared project planning workbook?",
    ]),
    "ood_application_debug_logging": (OOD, [
        "How can I configure Python logging to write application errors to a file?",
        "My Flask application creates duplicate log entries after enabling debug mode.",
        "How do I change the log level in a Django application?",
        "Can you explain the difference between logging and printing in Python?",
        "My application log file becomes too large after running overnight.",
        "How can I format timestamps in application logs for easier debugging?",
    ]),
    "ood_password_account_features": (OOD, [
        "How do I build a password reset page for a university portal?",
        "I want users to change their passwords from their account settings page.",
        "How can I implement a remember me option in a student registration website?",
        "My membership application needs separate login pages for students and staff.",
        "How do I validate password confirmation fields in a registration form?",
        "Can you help me design an account settings page with password update functionality?",
    ]),
    "ood_personal_file_encryption": (OOD, [
        "How can I encrypt personal documents before storing them on an external drive?",
        "I forgot the password for an encrypted archive containing my family photos.",
        "What is the easiest way to encrypt a USB drive on macOS?",
        "Can I transfer encrypted personal files between two Windows computers?",
        "How does full disk encryption protect my laptop if it gets stolen?",
        "Will encrypting my personal backup files affect file transfer speed?",
    ]),
}


def main():
    scenarios = dict(V3_SCENARIOS)

    overlap = set(scenarios) & set(NEW_SCENARIOS)
    if overlap:
        raise ValueError(f"Duplicate scenario IDs: {sorted(overlap)}")

    scenarios.update(NEW_SCENARIOS)

    rows = []
    for scenario_id, (label, examples) in scenarios.items():
        if len(examples) != 6:
            raise ValueError(f"{scenario_id} must contain exactly 6 examples")

        for text in examples:
            rows.append({
                "text": text.strip(),
                "label": label,
                "scenario_id": scenario_id,
            })

    normalized = [" ".join(r["text"].casefold().split()) for r in rows]
    if len(normalized) != len(set(normalized)):
        raise ValueError("Duplicate text detected")

    counts = Counter(r["label"] for r in rows)
    expected = {CYBER: 96, OOD: 96}

    if counts != expected:
        raise ValueError(f"Unexpected class balance: {counts}")

    if len(scenarios) != 32:
        raise ValueError(f"Expected 32 scenarios, got {len(scenarios)}")

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["text", "label", "scenario_id"]
        )
        writer.writeheader()
        writer.writerows(rows)

    print("DOMAIN V4 DATASET CREATED")
    print("Output:", OUTPUT)
    print("Rows:", len(rows))
    print("Labels:", dict(counts))
    print("Scenarios:", len(scenarios))
    print("New scenarios:", len(NEW_SCENARIOS))
    print("Rows per scenario:", sorted(Counter(
        r["scenario_id"] for r in rows
    ).values()))
    print("Duplicate texts:", len(normalized) - len(set(normalized)))


if __name__ == "__main__":
    main()
