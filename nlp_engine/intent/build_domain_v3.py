from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "nlp_engine/datasets/domain_v3.csv"

CYBER = "CYBERSECURITY"
OOD = "OUT_OF_DOMAIN"

SCENARIOS = {
    "cyber_idor": (CYBER, [
        "Can a customer retrieve another customer's invoice by changing an object ID in the URL?",
        "The API returns records belonging to other users when the account identifier is modified.",
        "How does broken object-level authorization expose private customer data?",
        "A logged-in user can access another tenant's profile through a predictable record identifier.",
        "What server-side checks prevent users from reading objects they do not own?",
        "Our application trusts the requested resource ID without checking the caller's ownership.",
    ]),
    "cyber_ransomware": (CYBER, [
        "Several workstations are encrypting shared files after a suspected ransomware infection.",
        "What should an incident response team do when ransomware begins spreading across network shares?",
        "A compromised endpoint is attempting to encrypt files on connected backup storage.",
        "How should we contain a ransomware incident while preserving evidence?",
        "Employees report ransom notes appearing on multiple company computers.",
        "What actions should the security team take after detecting ransomware activity on a server?",
    ]),
    "cyber_secrets": (CYBER, [
        "A production API token was accidentally committed to a public source repository.",
        "Our application contains cloud credentials directly inside its source code.",
        "What should we do after discovering a private signing key in a public Git commit?",
        "A developer embedded a privileged database password in a mobile application.",
        "How can exposed API secrets be abused to access production resources?",
        "We found an active access token in application logs that are visible to external users.",
    ]),
    "cyber_authorization": (CYBER, [
        "A normal account can invoke an administrative endpoint by changing a role field in the request.",
        "The application verifies login status but does not check permission before deleting records.",
        "How can missing authorization checks allow horizontal privilege escalation?",
        "Users can perform actions outside their assigned permissions by calling backend endpoints directly.",
        "An employee can access restricted reports despite having no assigned permission.",
        "What security controls prevent unauthorized actions against another user's account?",
    ]),
    "cyber_phishing": (CYBER, [
        "Employees received emails directing them to a fake company login page.",
        "Several staff members entered their passwords into a suspicious website linked from an email.",
        "How can we investigate a phishing campaign targeting our corporate accounts?",
        "A message impersonating the finance department asks employees to open an unfamiliar link.",
        "What indicators help identify credential-harvesting emails?",
        "Our mail gateway detected a message pretending to be an internal password reset notification.",
    ]),
    "cyber_ssh": (CYBER, [
        "How should we harden SSH access across our Linux server fleet?",
        "Our internet-facing servers still permit password-based SSH authentication for root.",
        "What risks arise from exposing SSH management access to the entire internet?",
        "We detected repeated unauthorized login attempts against the production SSH service.",
        "How can we restrict remote shell access to approved administrators?",
        "A server accepts weak SSH credentials and has no login rate limiting.",
    ]),
    "cyber_vulnerability": (CYBER, [
        "Could an unpatched Redis instance expose sensitive information to remote users?",
        "How do we determine whether our installed OpenSSL version is affected by a known CVE?",
        "A public vulnerability advisory describes remote code execution in our web server.",
        "Which remediation steps should follow confirmation that a production component is vulnerable?",
        "Our server software is missing a security fix released by its vendor.",
        "Can an attacker exploit this outdated package to execute commands remotely?",
    ]),
    "cyber_cloud_storage": (CYBER, [
        "A cloud storage bucket containing customer documents is publicly accessible.",
        "How can we investigate unintended public access to sensitive files in object storage?",
        "Our cloud audit logs show anonymous users downloading internal backups.",
        "What security controls prevent unauthorized access to production storage buckets?",
        "A storage policy grants read access to everyone on the internet.",
        "How should we respond to an exposed cloud backup containing confidential information?",
    ]),
    "cyber_injection": (CYBER, [
        "User input is concatenated into SQL queries and may allow database injection.",
        "How can SQL injection expose records from our production customer database?",
        "Our login endpoint appears vulnerable to injection through the username parameter.",
        "What protections should we apply to prevent malicious input from changing database queries?",
        "A security assessment found that an attacker can manipulate a database query through a search field.",
        "Can parameterized queries mitigate this vulnerability in our application?",
    ]),
    "cyber_incident_logs": (CYBER, [
        "Our authentication logs show successful logins from unfamiliar locations after repeated failures.",
        "How should we investigate suspicious privilege changes recorded on a production server?",
        "The SIEM detected unusual outbound connections from a database host.",
        "We observed an unexpected administrator account being created overnight.",
        "What evidence should be collected after detecting suspicious access to sensitive systems?",
        "A server is communicating with an unknown external host and triggering security alerts.",
    ]),
    "cyber_network_exposure": (CYBER, [
        "A production database port is reachable from untrusted external networks.",
        "How can we identify exposed management interfaces across our server environment?",
        "Our firewall rules allow public access to an internal administration service.",
        "A network scan found an unexpected service listening on a public-facing host.",
        "What risks result from leaving internal management ports exposed to the internet?",
        "We need to investigate an externally reachable service that should be restricted to the private network.",
    ]),
    "cyber_malware": (CYBER, [
        "An endpoint protection alert reports a suspicious executable launching from a temporary folder.",
        "How should we investigate malware detected on an employee workstation?",
        "A computer is making repeated connections to infrastructure associated with a known malware family.",
        "Our security monitoring detected an unknown process attempting to disable endpoint protection.",
        "What containment steps are appropriate after detecting a malware infection?",
        "A suspicious attachment launched a process that is modifying system startup settings.",
    ]),
    "ood_api_development": (OOD, [
        "How do I build a REST API that returns weather information for a list of cities?",
        "My Flask endpoint returns an empty JSON response even though the database query succeeds.",
        "Can you show me how to document API routes in a Python project?",
        "I need to paginate product results returned by a Django REST endpoint.",
        "How can I test an API response using pytest fixtures?",
        "My frontend sends the wrong JSON field name to a backend endpoint.",
    ]),
    "ood_database_design": (OOD, [
        "How should I design database tables for a university course registration system?",
        "My SQL query returns duplicate rows after joining customers and orders.",
        "What is database normalization and why is it useful?",
        "How can I add an index to speed up a product search query?",
        "I need to calculate monthly sales totals from a PostgreSQL table.",
        "Why does my application fail when two database transactions update the same row?",
    ]),
    "ood_file_recovery": (OOD, [
        "My laptop cannot open files after an external hard drive developed bad sectors.",
        "How can I recover photos accidentally deleted from a memory card?",
        "The file system on my USB drive appears corrupted after an unsafe removal.",
        "What is the safest way to back up family videos to another storage device?",
        "My computer stopped recognizing an external SSD after a power interruption.",
        "How do I restore an earlier version of a document from a local backup?",
    ]),
    "ood_spreadsheet_permissions": (OOD, [
        "How can I let some coworkers edit a spreadsheet while others can only view it?",
        "I want to protect selected cells in a shared Excel workbook.",
        "How do I create separate editor and viewer roles in a project planning sheet?",
        "Why can't my colleague modify a range in a shared Google spreadsheet?",
        "Can I restrict who changes formulas in a financial workbook?",
        "How do I share a spreadsheet with different access levels for each department?",
    ]),
    "ood_networking": (OOD, [
        "Why does my home Wi-Fi connection become slow when several devices are connected?",
        "How can I improve wireless coverage in a two-story apartment?",
        "My laptop keeps disconnecting from the office wireless network.",
        "What is the difference between a router and a network switch?",
        "How do I configure a guest Wi-Fi network for visitors at home?",
        "Why does video streaming buffer even though my internet speed test looks normal?",
    ]),
    "ood_disk_encryption": (OOD, [
        "How does full-disk encryption protect files if a laptop is lost?",
        "Can I encrypt an external hard drive using the built-in tools on macOS?",
        "I forgot the recovery key for my personal encrypted USB drive.",
        "What is the difference between file encryption and disk encryption?",
        "How can I move encrypted personal files to a new computer?",
        "Does encrypting a backup drive make copying files slower?",
    ]),
    "ood_membership_authentication": (OOD, [
        "How can a library website remember that a member has signed in?",
        "I am building a membership system for a local sports club.",
        "What information should a cinema membership card contain?",
        "How do I add a password reset page to a student portal project?",
        "Can a gym website support separate member and receptionist accounts?",
        "How should a book lending application store member login sessions?",
    ]),
    "ood_catalog_api": (OOD, [
        "Why does changing a product ID in my shopping catalog URL display a different item?",
        "How can I filter a REST API response by product category and price?",
        "My inventory API returns the wrong item when the URL contains a numeric identifier.",
        "How do I design endpoints for adding and removing products from a shopping cart?",
        "I need to expose product details through a public catalog API.",
        "What is the best way to sort catalog results by publication date?",
    ]),
    "ood_python_debugging": (OOD, [
        "My Python dictionary lookup returns None because the key does not exist.",
        "Why does changing a list index make my program display a different customer record?",
        "How do I debug a KeyError in a pandas data processing script?",
        "My Python function modifies a list even though I expected a separate copy.",
        "Can you explain how dictionaries store key-value pairs in Python?",
        "My application crashes because a variable contains a string instead of an integer.",
    ]),
    "ood_backup_operations": (OOD, [
        "How often should a small photography studio back up its project files?",
        "Can I automatically copy documents from my laptop to a network drive?",
        "What is the difference between incremental and full backups?",
        "How do I restore a deleted folder from a Windows backup?",
        "I need a backup schedule for a small accounting office.",
        "Why does my scheduled backup job skip files that are currently open?",
    ]),
    "ood_cloud_deployment": (OOD, [
        "How can I deploy a Django application to a cloud hosting platform?",
        "My cloud application cannot connect to its managed PostgreSQL database.",
        "What is the easiest way to configure environment variables for a staging deployment?",
        "How do I scale a web application when website traffic increases?",
        "My container exits immediately after the deployment starts.",
        "Can you explain the difference between a virtual machine and a managed app service?",
    ]),
    "ood_general_troubleshooting": (OOD, [
        "My laptop becomes unusually hot when I run video editing software.",
        "Why does a printer remain offline after I reconnect it to the office network?",
        "How can I check which application is using most of my computer memory?",
        "My phone cannot synchronize calendar events with my laptop.",
        "What should I do when a desktop application freezes during startup?",
        "How can I improve the battery life of a university laptop?",
    ]),
}


def main():
    rows = []

    for scenario_id, (label, examples) in SCENARIOS.items():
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
    if counts != {CYBER: 72, OOD: 72}:
        raise ValueError(f"Unexpected class balance: {counts}")

    if len(SCENARIOS) != 24:
        raise ValueError(f"Expected 24 scenarios, got {len(SCENARIOS)}")

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["text", "label", "scenario_id"]
        )
        writer.writeheader()
        writer.writerows(rows)

    print("DOMAIN V3 DATASET CREATED")
    print("Output:", OUTPUT)
    print("Rows:", len(rows))
    print("Labels:", dict(counts))
    print("Scenarios:", len(SCENARIOS))
    print("Rows per scenario:", sorted(Counter(
        r["scenario_id"] for r in rows
    ).values()))
    print("Duplicate texts:", len(normalized) - len(set(normalized)))


if __name__ == "__main__":
    main()
