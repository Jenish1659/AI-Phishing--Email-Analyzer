from typing import List
from app.engine.models import ParsedEmail, Finding, FindingCategory, FindingSeverity

def analyze_urls(email: ParsedEmail) -> List[Finding]:
    findings: List[Finding] = []
    urls = email.urls

    if not urls:
        return findings

    # 1. Check for Anchor Text Mismatch (Hyperlink Masking)
    mismatches = [u for u in urls if u.text_mismatch]
    if mismatches:
        for u in mismatches:
            findings.append(Finding(
                id="URL-001",
                category=FindingCategory.URL,
                severity=FindingSeverity.CRITICAL,
                title="Hyperlink Text vs Destination URL Mismatch",
                description=f"The visible link text displays '{u.anchor_text}', but the actual link destination points to '{u.domain}'.",
                why="Attackers deceive users by rendering a trusted domain (like a bank or corporate portal) in visible text while directing clicks to an adversary server.",
                what_to_do="Never click masked links. Check the actual destination URL by hovering or inspecting the raw link.",
                points=35,
                evidence=f"Visible: {u.anchor_text} | Real Target: {u.defanged_url}"
            ))

    # 2. Raw IP Address Host in URL
    ip_urls = [u for u in urls if u.has_ip_host]
    if ip_urls:
        sample = ip_urls[0]
        findings.append(Finding(
            id="URL-002",
            category=FindingCategory.URL,
            severity=FindingSeverity.HIGH,
            title="Direct IP Address Used in URL Destination",
            description=f"The link '{sample.defanged_url}' utilizes a raw numerical IP address instead of a registered domain name.",
            why="Reputable organizations use registered domain names with SSL certificates. Raw IP addresses are commonly deployed in transient phishing kits to bypass domain reputation blocklists.",
            what_to_do="Do not browse to raw IP addresses provided in unexpected messages.",
            points=30,
            evidence=sample.defanged_url
        ))

    # 3. Known URL Shorteners
    short_urls = [u for u in urls if u.is_shortener]
    if short_urls:
        sample = short_urls[0]
        findings.append(Finding(
            id="URL-003",
            category=FindingCategory.URL,
            severity=FindingSeverity.MEDIUM,
            title="URL Shortening Service Used to Obscure Destination",
            description=f"The email contains link(s) using URL shortener '{sample.domain}' ({sample.defanged_url}).",
            why="URL shorteners conceal the ultimate destination, preventing both mail filters and human recipients from assessing domain reputation prior to clicking.",
            what_to_do="Use a URL expander / unshortener service or avoid clicking shortened links in unexpected emails.",
            points=15,
            evidence=sample.defanged_url
        ))

    # 4. Sensitive Authentication / Credential Keywords in URL
    auth_urls = [u for u in urls if u.has_suspicious_keywords]
    if auth_urls:
        sample = auth_urls[0]
        findings.append(Finding(
            id="URL-004",
            category=FindingCategory.URL,
            severity=FindingSeverity.HIGH,
            title="Suspicious Authentication or Account Path in URL",
            description=f"URL '{sample.defanged_url}' targets sensitive keywords (e.g. login, verify, password, account, banking).",
            why="Phishing lures frequently direct targets to cloned authentication pages designed to harvest credentials and session tokens.",
            what_to_do="Navigate to the service manually through your browser bookmarks rather than clicking links requesting account verification.",
            points=20,
            evidence=sample.defanged_url
        ))

    # 5. Non-Standard Port in URL
    port_urls = [u for u in urls if u.has_unusual_port]
    if port_urls:
        sample = port_urls[0]
        findings.append(Finding(
            id="URL-005",
            category=FindingCategory.URL,
            severity=FindingSeverity.MEDIUM,
            title="Non-Standard Web Port in URL",
            description=f"URL '{sample.defanged_url}' routes to a non-standard port.",
            why="Standard web traffic uses ports 80 (HTTP) and 443 (HTTPS). Alternative ports are frequently used on compromised consumer devices or unauthorized web servers.",
            what_to_do="Do not connect to services running on non-standard ports sent via email.",
            points=15,
            evidence=sample.defanged_url
        ))

    # 6. Insecure HTTP for potentially sensitive link
    http_sensitive = [u for u in urls if not u.is_https and (u.has_suspicious_keywords or u.risk_score > 20)]
    if http_sensitive:
        sample = http_sensitive[0]
        findings.append(Finding(
            id="URL-006",
            category=FindingCategory.URL,
            severity=FindingSeverity.MEDIUM,
            title="Insecure HTTP Protocol on Action Link",
            description=f"Link '{sample.defanged_url}' uses unencrypted HTTP rather than HTTPS.",
            why="Modern legitimate services exclusively employ HTTPS with encryption for user interactions, especially any account, login, or verification action.",
            what_to_do="Avoid submitting any data over unencrypted HTTP links.",
            points=15,
            evidence=sample.defanged_url
        ))

    return findings
