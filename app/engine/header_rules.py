import re
from typing import List
from app.engine.models import ParsedEmail, Finding, FindingCategory, FindingSeverity
from app.parser.email_parser import parse_email_address_domain

SUSPICIOUS_MAILERS = [
    "phpmailer", "massmail", "darkmailer", "sendgrid", "superemail", "directmail"
]

def analyze_headers(email: ParsedEmail) -> List[Finding]:
    findings: List[Finding] = []
    headers = email.headers

    if not headers:
        return findings

    # 1. Authentication-Results (SPF, DKIM, DMARC)
    auth_results = headers.get("Authentication-Results", "") or headers.get("ARC-Authentication-Results", "")
    auth_lower = auth_results.lower()

    if auth_results:
        # Check SPF fail
        if "spf=fail" in auth_lower or "spf=softfail" in auth_lower:
            spf_evidence = re.search(r'spf=(?:softfail|fail)[^;]*', auth_lower)
            findings.append(Finding(
                id="HEADER-001",
                category=FindingCategory.HEADER,
                severity=FindingSeverity.HIGH,
                title="SPF (Sender Policy Framework) Authentication Failure",
                description="The sending mail server is not authorized by the domain's SPF DNS record to send on its behalf.",
                why="SPF verifies that the transmitting server IP is permitted by the domain owner. A failure indicates likely sender address spoofing.",
                what_to_do="Treat this email with high suspicion. The claimed sender domain was likely spoofed.",
                points=25,
                evidence=spf_evidence.group(0) if spf_evidence else "spf=fail"
            ))

        # Check DKIM fail
        if "dkim=fail" in auth_lower:
            dkim_evidence = re.search(r'dkim=fail[^;]*', auth_lower)
            findings.append(Finding(
                id="HEADER-002",
                category=FindingCategory.HEADER,
                severity=FindingSeverity.HIGH,
                title="DKIM (DomainKeys Identified Mail) Cryptographic Signature Failed",
                description="The cryptographic signature verifying message integrity and authenticity failed validation.",
                why="A failed DKIM signature implies the email was altered in transit or signed with an invalid cryptographic key.",
                what_to_do="Do not trust message authenticity or sensitive claims made in this email.",
                points=25,
                evidence=dkim_evidence.group(0) if dkim_evidence else "dkim=fail"
            ))

        # Check DMARC fail
        if "dmarc=fail" in auth_lower:
            dmarc_evidence = re.search(r'dmarc=fail[^;]*', auth_lower)
            findings.append(Finding(
                id="HEADER-003",
                category=FindingCategory.HEADER,
                severity=FindingSeverity.CRITICAL,
                title="DMARC Policy Rejection / Alignment Failure",
                description="The message failed DMARC alignment validation between From header and authentication mechanisms.",
                why="DMARC protects domain reputation. A failure means neither SPF nor DKIM could legitimately align with the From header.",
                what_to_do="Report and isolate the message; it is virtually certain to be spoofed or unauthorized.",
                points=30,
                evidence=dmarc_evidence.group(0) if dmarc_evidence else "dmarc=fail"
            ))

    # 2. Return-Path Mismatch
    return_path = headers.get("Return-Path", "")
    if return_path and email.sender_domain:
        _, _, ret_domain = parse_email_address_domain(return_path)
        if ret_domain and ret_domain != email.sender_domain:
            findings.append(Finding(
                id="HEADER-004",
                category=FindingCategory.HEADER,
                severity=FindingSeverity.MEDIUM,
                title="Return-Path Domain Divergence",
                description=f"Bounce routing ('{ret_domain}') differs from the sender domain ('{email.sender_domain}').",
                why="While sometimes used in legitimate marketing relays, discrepancy between From and Return-Path can indicate an external sender disguising as a trusted brand.",
                what_to_do="Check if the sender is an authorized external email relay service before proceeding.",
                points=15,
                evidence=f"From: {email.sender_domain} | Return-Path: {ret_domain}"
            ))

    # 3. Suspicious X-Mailer header
    x_mailer = headers.get("X-Mailer", "")
    if x_mailer:
        x_lower = x_mailer.lower()
        if any(sm in x_lower for sm in SUSPICIOUS_MAILERS):
            findings.append(Finding(
                id="HEADER-005",
                category=FindingCategory.HEADER,
                severity=FindingSeverity.MEDIUM,
                title="Suspicious Mail User Agent (X-Mailer)",
                description=f"Message was dispatched using mailer software '{x_mailer}', frequently associated with automated mass phishing.",
                why="Standard corporate users generate mail via desktop or mobile clients (Outlook, Apple Mail), not scripted mass-mailing libraries.",
                what_to_do="Review email provenance carefully before trusting requests.",
                points=15,
                evidence=x_mailer
            ))

    return findings
