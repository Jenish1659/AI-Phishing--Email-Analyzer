import re
from typing import List
from app.engine.models import ParsedEmail, Finding, FindingCategory, FindingSeverity

WELL_KNOWN_BRANDS = {
    "microsoft": ["microsoft.com", "office.com", "live.com", "outlook.com", "microsoftonline.com", "azure.com"],
    "apple": ["apple.com", "icloud.com"],
    "google": ["google.com", "gmail.com", "googlemail.com"],
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.de"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "meta.com", "instagram.com"],
    "meta": ["meta.com", "facebook.com", "instagram.com"],
    "chase": ["chase.com", "jpmorganchase.com"],
    "bank of america": ["bankofamerica.com", "bofa.com"],
    "wells fargo": ["wellsfargo.com"],
    "dhl": ["dhl.com", "dhl.de"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "usps": ["usps.com"],
    "dropbox": ["dropbox.com"],
    "linkedin": ["linkedin.com"],
    "docu sign": ["docusign.com"],
    "docusign": ["docusign.com"]
}

FREE_MAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "protonmail.com", "proton.me", "mail.com", "zoho.com", "gmx.com", "yandex.com"
}

GENERIC_AUTHORITY_TITLES = [
    "it support", "it helpdesk", "system administrator", "security team",
    "account verification", "billing department", "compliance alert",
    "service desk", "customer service", "fraud prevention"
]

def analyze_sender(email: ParsedEmail) -> List[Finding]:
    findings: List[Finding] = []
    
    sender_name = (email.sender_name or "").strip()
    sender_email = (email.email_domain_normalized() if hasattr(email, "email_domain_normalized") else email.sender_email or "").strip().lower()
    sender_domain = (email.sender_domain or "").strip().lower()
    name_lower = sender_name.lower()
    
    # Check 1: Missing sender information
    if not sender_email or not sender_domain:
        findings.append(Finding(
            id="SENDER-001",
            category=FindingCategory.SENDER,
            severity=FindingSeverity.HIGH,
            title="Missing or Unparseable Sender Address",
            description="The email lacks a standard RFC-compliant sender email address.",
            why="Phishing actors sometimes strip or corrupt the From header to evade automated perimeter filters.",
            what_to_do="Do not reply or interact with messages with missing or forged sender identities.",
            points=20,
            evidence=email.sender_raw or "(empty)"
        ))
        return findings

    # Check 2: Brand Impersonation / Display Name Spoofing
    for brand, legit_domains in WELL_KNOWN_BRANDS.items():
        if brand in name_lower:
            # Check if actual domain belongs to the brand
            is_legit = any(sender_domain == d or sender_domain.endswith("." + d) for d in legit_domains)
            if not is_legit:
                findings.append(Finding(
                    id="SENDER-002",
                    category=FindingCategory.SENDER,
                    severity=FindingSeverity.CRITICAL,
                    title=f"Brand Display Name Spoofing ({brand.title()})",
                    description=f"The sender display name claims to be '{sender_name}', but the email originated from an unrelated domain '{sender_domain}'.",
                    why=f"Attackers routinely set their display name to trusted brands like {brand.title()} to trick recipients who glance only at the name and not the actual address.",
                    what_to_do=f"Never trust the display name alone. Legitimate communications from {brand.title()} will come from their official domain ({', '.join(legit_domains)}).",
                    points=30,
                    evidence=f"Display Name: '{sender_name}' | Actual From Address: '{sender_email}'"
                ))
                break

    # Check 3: Corporate / Authority Persona from Free Webmail
    if sender_domain in FREE_MAIL_PROVIDERS:
        for title in GENERIC_AUTHORITY_TITLES:
            if title in name_lower:
                findings.append(Finding(
                    id="SENDER-003",
                    category=FindingCategory.SENDER,
                    severity=FindingSeverity.HIGH,
                    title="Administrative Authority Claim from Public Free Webmail",
                    description=f"Sender display name implies administrative authority ('{sender_name}'), but is sent from public free webmail provider '{sender_domain}'.",
                    why="Legitimate enterprise IT, security, and billing departments never conduct official administration via free public email accounts like Gmail or Yahoo.",
                    what_to_do="Reject the request and report this email to your organization's real IT security helpdesk.",
                    points=25,
                    evidence=f"Display Name: '{sender_name}' | Email: '{sender_email}'"
                ))
                break

    # Check 4: Reply-To Domain Mismatch
    if email.reply_to_domain and sender_domain:
        if email.reply_to_domain != sender_domain:
            findings.append(Finding(
                id="SENDER-004",
                category=FindingCategory.SENDER,
                severity=FindingSeverity.HIGH,
                title="Reply-To Domain Mismatch",
                description=f"The Reply-To address ('{email.reply_to_email}') routes replies to domain '{email.reply_to_domain}', which differs from sender domain '{sender_domain}'.",
                why="Attackers often forge a legitimate sender address in 'From' to pass visual scrutiny, but divert victims' responses to a malicious inbox controlled by the adversary.",
                what_to_do="Do not click 'Reply'. Inspect headers or contact the sender through a known, pre-established channel.",
                points=25,
                evidence=f"From: {sender_domain} | Reply-To: {email.reply_to_domain}"
            ))

    return findings
