import re
from typing import List, Set
from app.engine.models import ParsedEmail, Finding, FindingCategory, FindingSeverity
from app.engine.sender_rules import FREE_MAIL_PROVIDERS
from app.parser.url_extractor import IPV4_REGEX

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".buzz", ".work", ".rest", ".country",
    ".gq", ".cf", ".ml", ".tk", ".ga", ".quest", ".monster", ".fit",
    ".cam", ".icu", ".sbs", ".cyou", ".mom", ".kim", ".hair"
}

POPULAR_BRANDS = [
    "paypal", "microsoft", "office365", "apple", "google", "netflix",
    "amazon", "chase", "wellsfargo", "bankofamerica", "dhl", "fedex",
    "ups", "docusign", "dropbox", "instagram", "facebook", "linkedin"
]

def analyze_domains(email: ParsedEmail) -> List[Finding]:
    findings: List[Finding] = []
    
    sender_domain = (email.sender_domain or "").strip().lower()
    
    # Collect all domains observed in email (sender + all URL domains)
    all_domains: Set[str] = set()
    if sender_domain:
        all_domains.add(sender_domain)
    for url_obj in email.urls:
        if url_obj.domain:
            all_domains.add(url_obj.domain)

    # Check 1: Suspicious / High-Abuse TLDs
    for domain in all_domains:
        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                findings.append(Finding(
                    id="DOMAIN-001",
                    category=FindingCategory.DOMAIN,
                    severity=FindingSeverity.MEDIUM,
                    title="Suspicious or High-Abuse TLD Detected",
                    description=f"The domain '{domain}' uses top-level domain '{tld}', which is frequently leveraged in automated spam and disposable phishing kits.",
                    why="Cybercriminals favor low-cost or unvetted TLDs due to minimal registration scrutiny and disposable infrastructure.",
                    what_to_do="Exercise heightened caution with emails routing to this TLD, especially for financial, login, or verification workflows.",
                    points=15,
                    evidence=f"Domain: {domain} | TLD: {tld}"
                ))
                break

    # Check 2: Punycode / IDN Homoglyph Attack (xn--)
    for domain in all_domains:
        if "xn--" in domain:
            findings.append(Finding(
                id="DOMAIN-002",
                category=FindingCategory.DOMAIN,
                severity=FindingSeverity.CRITICAL,
                title="Internationalized Domain (Punycode) Homoglyph Indicator",
                description=f"The domain '{domain}' utilizes Punycode encoding ('xn--'), which can mimic authentic brand names using lookalike Unicode characters.",
                why="Homoglyph attacks replace standard Latin characters with identical-looking Cyrillic or Greek characters to visually deceive users (e.g. replacing 'o' or 'a').",
                what_to_do="Do not proceed to this domain. Manually type the destination address into your browser rather than clicking.",
                points=35,
                evidence=domain
            ))

    # Check 3: Excessive Hyphens (Deceptive Domain Stacking)
    for domain in all_domains:
        hyphen_count = domain.count("-")
        if hyphen_count >= 3:
            findings.append(Finding(
                id="DOMAIN-003",
                category=FindingCategory.DOMAIN,
                severity=FindingSeverity.HIGH,
                title="Excessive Domain Hyphenation",
                description=f"The domain '{domain}' contains {hyphen_count} hyphens, a common pattern in deceptive domain registrations.",
                why="Legitimate organizations rarely use multiple hyphens in core domains. Threat actors chain words together (e.g. 'account-security-update-center') to appear authentic.",
                what_to_do="Inspect the base domain carefully before trusting any content or authentication request.",
                points=20,
                evidence=domain
            ))

    # Check 4: Brand Name Hidden in Subdomain / Path
    for domain in all_domains:
        parts = domain.split(".")
        if len(parts) >= 3:
            subdomains = parts[:-2] # Everything before root domain and TLD
            subdomain_str = ".".join(subdomains)
            for brand in POPULAR_BRANDS:
                if brand in subdomain_str:
                    # Check if root domain actually matches brand
                    root_domain = parts[-2]
                    if brand not in root_domain:
                        findings.append(Finding(
                            id="DOMAIN-004",
                            category=FindingCategory.DOMAIN,
                            severity=FindingSeverity.CRITICAL,
                            title=f"Brand Deception in Subdomain ({brand.title()})",
                            description=f"The domain '{domain}' embeds trusted brand '{brand}' in a subdomain, but the actual authoritative root domain is '{'.'.join(parts[-2:])}'.",
                            why="Users frequently read left-to-right and spot 'paypal' or 'microsoft', missing that the controlling root domain belongs to an external third party.",
                            what_to_do="Verify the root domain (the last two segments before the path). Do not enter any credentials.",
                            points=30,
                            evidence=f"Full Host: {domain} | Genuine Root Domain: {'.'.join(parts[-2:])}"
                        ))
                        break

    # Check 5: Sender Domain vs Primary Link Domain Discrepancy
    if sender_domain and email.urls:
        external_url_domains = set()
        for u in email.urls:
            if u.domain and not IPV4_REGEX.match(u.domain):
                # Filter out generic email tracking or unsubscribe if necessary
                if u.domain != sender_domain and not u.domain.endswith("." + sender_domain) and not sender_domain.endswith("." + u.domain):
                    external_url_domains.add(u.domain)
        
        if external_url_domains and sender_domain not in FREE_MAIL_PROVIDERS:
            sample_external = list(external_url_domains)[:3]
            findings.append(Finding(
                id="DOMAIN-005",
                category=FindingCategory.DOMAIN,
                severity=FindingSeverity.HIGH,
                title="Sender and Link Destination Domain Mismatch",
                description=f"Email claims to originate from '{sender_domain}', but embedded links redirect to external domains: {', '.join(sample_external)}.",
                why="Phishing emails frequently pose as trusted services while directing traffic to unrelated attacker-controlled landing pages.",
                what_to_do="Do not click links. Verify the request through the official website of the claiming organization.",
                points=25,
                evidence=f"Sender Domain: {sender_domain} | Link Destinations: {', '.join(sample_external)}"
            ))

    return findings
