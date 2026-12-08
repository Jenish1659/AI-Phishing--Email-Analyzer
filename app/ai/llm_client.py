import json
import httpx
from typing import Optional, Dict, Any, List
from app.config import settings
from app.engine.models import ParsedEmail, Finding, RiskScore, AIAssessment

GEMINI_API_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

class GeminiClient:
    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None):
        self.api_key = api_key or settings.GEMINI_API_KEY
        self.model = model or settings.GEMINI_MODEL

    def is_configured(self) -> bool:
        return bool(self.api_key and len(self.api_key.strip()) > 10)

    async def generate_threat_assessment(
        self,
        email: ParsedEmail,
        risk: RiskScore,
        findings: List[Finding]
    ) -> Optional[AIAssessment]:
        if not self.is_configured():
            return None

        # Build prompt with structured context
        findings_summary = "\n".join([
            f"- [{f.severity.value}] {f.title} (Category: {f.category.value}): {f.description}. Evidence: {f.evidence or 'N/A'}"
            for f in findings
        ]) or "No major suspicious indicators detected."

        urls_summary = "\n".join([
            f"- Destination: {u.defanged_url} (Domain: {u.domain}, HTTPS: {u.is_https}, Anchor: {u.anchor_text or 'N/A'}, Mismatch: {u.text_mismatch})"
            for u in email.urls[:5]
        ]) or "No URLs found."

        prompt = f"""
You are an advanced Cybersecurity SOC Tier-3 Threat Intelligence Analyst.
Analyze the following email metadata and deterministic rule-engine findings:

EMAIL DETAILS:
- Sender Name: {email.sender_name or 'N/A'}
- Sender Email: {email.sender_email or 'N/A'}
- Sender Domain: {email.sender_domain or 'N/A'}
- Reply-To: {email.reply_to or 'N/A'}
- Subject: {email.subject or 'N/A'}
- Date: {email.date or 'N/A'}

EXTRACTED URLS:
{urls_summary}

DETERMINISTIC SECURITY FINDINGS:
{findings_summary}

COMPUTED RISK SCORE: {risk.score}/100 ({risk.level.value} RISK)

EMAIL BODY EXCERPT:
\"\"\"{email.body_text[:1200]}\"\"\"

Generate an authoritative security threat assessment. Return ONLY a valid JSON object matching this exact schema:
{{
  "summary": "1-2 sentence executive threat summary",
  "threat_narrative": "Detailed technical analysis of the attack vector, deception techniques, and likelihood of phishing vs legitimate communication",
  "key_risks": ["Risk point 1", "Risk point 2", "Risk point 3"],
  "recommended_actions": ["Actionable advice 1", "Actionable advice 2", "Actionable advice 3"],
  "confidence": "HIGH"
}}
"""

        endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent?key={self.api_key}"
        payload = {
            "contents": [
                {
                    "parts": [{"text": prompt}]
                }
            ],
            "generationConfig": {
                "temperature": 0.2,
                "responseMimeType": "application/json"
            }
        }

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(endpoint, json=payload)
                if resp.status_code != 200:
                    return None
                
                data = resp.json()
                candidates = data.get("candidates", [])
                if not candidates:
                    return None
                
                content_text = candidates[0].get("content", {}).get("parts", [{}])[0].get("text", "")
                parsed_json = json.loads(content_text)
                
                return AIAssessment(
                    summary=parsed_json.get("summary", "Analysis completed."),
                    threat_narrative=parsed_json.get("threat_narrative", ""),
                    key_risks=parsed_json.get("key_risks", []),
                    recommended_actions=parsed_json.get("recommended_actions", []),
                    confidence=parsed_json.get("confidence", "HIGH"),
                    provider=f"Google Gemini ({self.model})"
                )
        except Exception:
            return None
