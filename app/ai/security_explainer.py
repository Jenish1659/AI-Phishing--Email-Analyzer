from typing import List, Optional
from app.engine.models import ParsedEmail, Finding, RiskScore, RiskLevel, AIAssessment, FindingCategory
from app.ai.llm_client import GeminiClient

class SecurityExplainer:
    @staticmethod
    async def generate_assessment(
        email: ParsedEmail,
        risk: RiskScore,
        findings: List[Finding],
        api_key_override: Optional[str] = None
    ) -> AIAssessment:
        # 1. Try Live Gemini LLM if key is available
        client = GeminiClient(api_key=api_key_override)
        if client.is_configured():
            assessment = await client.generate_threat_assessment(email, risk, findings)
            if assessment:
                return assessment

        # 2. Expert Security Intelligence Synthesis (Offline / Air-Gapped Engine)
        return SecurityExplainer._synthesize_offline_assessment(email, risk, findings)

    @staticmethod
    def _synthesize_offline_assessment(
        email: ParsedEmail,
        risk: RiskScore,
        findings: List[Finding]
    ) -> AIAssessment:
        level = risk.level
        score = risk.score

        # Identify key attack facets
        has_brand_spoof = any("Spoofing" in f.title or "Authority Claim" in f.title for f in findings)
        has_domain_mismatch = any("Mismatch" in f.title or "Brand Deception" in f.title for f in findings)
        has_url_risk = any(f.category == FindingCategory.URL for f in findings)
        has_cred_request = any("Credential" in f.title for f in findings)
        has_urgency = any(f.category == FindingCategory.SUBJECT or "Urgency" in f.title or "Deadlines" in f.title for f in findings)
        has_financial = any("Financial" in f.title for f in findings)
        has_mal_attachment = any(f.category == FindingCategory.ATTACHMENT for f in findings)
        has_anchor_mismatch = any("Hyperlink Text vs Destination" in f.title for f in findings)
        has_quishing = any(f.category == FindingCategory.QUISHING for f in findings)

        # Build executive summary
        if level == RiskLevel.CRITICAL:
            summary = (
                f"CRITICAL THREAT DETECTED ({score}/100). The message exhibits high-confidence indicators "
                f"of malicious phishing and active social engineering designed to compromise user credentials or infrastructure."
            )
        elif level == RiskLevel.HIGH:
            summary = (
                f"HIGH RISK DETECTED ({score}/100). Significant deceptive markers and psychological urgency cues "
                f"suggest this message is a targeted phishing or fraudulent communication."
            )
        elif level == RiskLevel.MEDIUM:
            summary = (
                f"SUSPICIOUS / ELEVATED RISK ({score}/100). The email contains anomalies such as domain discrepancies "
                f"or external links that warrant manual scrutiny before taking any requested action."
            )
        else:
            summary = (
                f"LOW RISK ({score}/100). No prominent malicious patterns, credential harvesting triggers, "
                f"or deceptive sender indicators were identified."
            )

        # Build threat narrative
        narrative_paragraphs = []
        if level in (RiskLevel.CRITICAL, RiskLevel.HIGH):
            narrative_paragraphs.append(
                f"Analysis reveals multiple converging attack vectors in this message. "
                f"The sender address ('{email.sender_email or email.sender_raw}') demonstrates patterns consistent with phishing delivery."
            )
            if has_brand_spoof:
                narrative_paragraphs.append(
                    "The sender display name attempts to establish artificial trust by impersonating a reputable brand or administrative entity, "
                    "while transmitting from an unauthenticated or external domain."
                )
            if has_anchor_mismatch:
                narrative_paragraphs.append(
                    "A critical deception technique (hyperlink masking) was identified: the visible text shown to the user portrays a legitimate "
                    "or familiar destination, but the underlying hyperlink navigates to an entirely different web host."
                )
            if has_urgency and has_cred_request:
                narrative_paragraphs.append(
                    "The message relies on classic social engineering tactics, combining fabricated urgency (time constraints, threat of account suspension) "
                    "with direct prompts to verify credentials or submit sensitive authentication details."
                )
            elif has_financial:
                narrative_paragraphs.append(
                    "The content solicits immediate wire routing, banking modifications, or payment verification, typical of Business Email Compromise (BEC) "
                    "and financial diversion fraud."
                )
            if has_mal_attachment:
                narrative_paragraphs.append(
                    "Attached payloads present high risk of malware execution (e.g. macro dropper, script execution, or disk image container)."
                )
            if has_quishing:
                narrative_paragraphs.append(
                    "The attack incorporates Quishing (QR Code Phishing), deploying embedded barcode graphics to steer targets onto personal mobile devices where perimeter firewall inspection and URL reputation controls are unavailable."
                )
        elif level == RiskLevel.MEDIUM:
            narrative_paragraphs.append(
                "While direct credential harvesting or known malware patterns were not definitively confirmed, the message exhibits notable discrepancies. "
                "These include generic greetings, unfamiliar top-level domains, or links that divert traffic away from the sender's stated organization."
            )
        else:
            narrative_paragraphs.append(
                "Standard structural heuristics indicate ordinary communication parameters. Sender domain aligns with email headers, "
                "no coercive credential harvesting language was observed, and embedded links utilize secure protocols without masking."
            )

        threat_narrative = " ".join(narrative_paragraphs)

        # Extract top key risks
        key_risks = []
        if has_quishing:
            key_risks.append("Quishing (QR Code Phishing) Vector Detected")
        if has_brand_spoof:
            key_risks.append("Brand / Display Name Spoofing")
        if has_anchor_mismatch:
            key_risks.append("Masked Hyperlink Destination Mismatch")
        if has_cred_request:
            key_risks.append("Direct Credential / Password Harvesting Lure")
        if has_urgency:
            key_risks.append("Psychological Coercion & Artificial Urgency")
        if has_financial:
            key_risks.append("Financial / Wire Transfer Redirection Risk")
        if has_domain_mismatch:
            key_risks.append("Sender vs Destination Domain Discrepancy")
        if has_mal_attachment:
            key_risks.append("High-Risk Executable or Script Attachment")
        if not key_risks and findings:
            key_risks = [f.title for f in findings[:4]]
        if not key_risks:
            key_risks = ["Standard external communication (no elevated risk vectors)"]

        # Actionable defensive recommendations
        actions = []
        if level in (RiskLevel.CRITICAL, RiskLevel.HIGH):
            if has_quishing:
                actions.append("DO NOT scan any embedded QR codes or barcodes with your smartphone or camera.")
            actions.append("DO NOT click any hyperlinks or copy-paste URLs contained in this email.")
            actions.append("DO NOT download, open, or extract any attachments included with this message.")
            actions.append("DO NOT provide passwords, two-factor authentication codes, or financial information.")
            actions.append("If this email claims to be an urgent notice from an organization you use, open your browser and navigate directly to their official portal.")
            actions.append("Report this message as a phishing attempt to your internal IT security / SOC team.")
        elif level == RiskLevel.MEDIUM:
            actions.append("Inspect sender address and link destinations thoroughly before responding.")
            actions.append("Verify the legitimacy of any unexpected request via an out-of-band communication channel (phone call or verified chat).")
            actions.append("Avoid entering login details on pages linked from this email.")
        else:
            actions.append("Standard caution: Verify the sender is known to you before sharing confidential data.")
            actions.append("Ensure HTTPS is active whenever entering credentials on any website.")

        return AIAssessment(
            summary=summary,
            threat_narrative=threat_narrative,
            key_risks=key_risks,
            recommended_actions=actions,
            confidence="HIGH",
            provider="Security Intelligence Reasoning Engine"
        )
