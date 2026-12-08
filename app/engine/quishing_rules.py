from typing import List
from app.engine.models import ParsedEmail, Finding, FindingCategory, FindingSeverity, RiskLevel

def analyze_quishing(email: ParsedEmail) -> List[Finding]:
    findings: List[Finding] = []
    qr_codes = email.qr_codes

    if not qr_codes:
        return findings

    subject_lower = (email.subject or "").lower()
    body_lower = (email.body_text or "").lower()
    full_text = f"{subject_lower} {body_lower}"

    for idx, qr in enumerate(qr_codes, 1):
        # 1. Base Quishing Finding (QR code with URL)
        if qr.is_url:
            url_obj = qr.url_analysis
            points = 30
            sev = FindingSeverity.HIGH
            
            # If URL is high risk or critical
            if url_obj and url_obj.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                sev = FindingSeverity.CRITICAL
                points = 35

            findings.append(Finding(
                id=f"QUISH-001-{idx}",
                category=FindingCategory.QUISHING,
                severity=sev,
                title=f"Quishing Vector: QR Code Embedded Destination Link ({qr.source})",
                description=f"A QR code in '{qr.source}' decodes to destination: '{qr.defanged_text}'.",
                why="Attackers deploy Quishing (QR Code Phishing) to bypass email gateway text scanners, relying on victims using their mobile camera to open unmonitored browser sessions.",
                what_to_do="Do NOT scan this QR code with any mobile device or camera. Corporate MFA or account services never request authentication via unverified QR graphics in unsolicited emails.",
                points=points,
                evidence=f"Source: {qr.source} | Decoded Target: {qr.defanged_text}"
            ))

        # 2. Quishing combined with MFA/2FA/Urgent pretext
        is_mfa_pretext = any(term in full_text for term in ("mfa", "2fa", "two-factor", "authenticator", "microsoft authenticator", "duo", "reset password", "verify identity", "security requirement"))
        if is_mfa_pretext and qr.is_url:
            findings.append(Finding(
                id=f"QUISH-002-{idx}",
                category=FindingCategory.QUISHING,
                severity=FindingSeverity.CRITICAL,
                title="Deceptive MFA / Identity Verification QR Code Lure",
                description="The email leverages an MFA/Authenticator migration or password verification pretext instructing the user to scan an embedded QR code.",
                why="Modern phishing campaigns disguise credential harvesting pages as corporate multi-factor authentication enrollment or session renewal QR codes.",
                what_to_do="Verify any MFA re-enrollment request directly with your internal IT security department via phone or official internal ticketing portal.",
                points=35,
                evidence=f"Pretext terms matched in email content with QR code targeting: {qr.defanged_text}"
            ))

    return findings
