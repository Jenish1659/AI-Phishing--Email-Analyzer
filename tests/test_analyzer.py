import pytest
from app.parser.email_parser import EmailParser, parse_email_address_domain
from app.parser.url_extractor import defang_url, analyze_single_url, extract_and_analyze_urls
from app.engine.scoring import evaluate_email_security
from app.ai.security_explainer import SecurityExplainer
from app.engine.models import RiskLevel, FindingSeverity

def test_defang_url():
    assert defang_url("https://malicious-site.com/login") == "hxxps://malicious-site[.]com/login"
    assert defang_url("http://192.168.1.1/admin") == "hxxp://192[.]168[.]1[.]1/admin"

def test_parse_email_address_domain():
    name, addr, domain = parse_email_address_domain("PayPal Security <security@paypal-update.xyz>")
    assert name == "PayPal Security"
    assert addr == "security@paypal-update.xyz"
    assert domain == "paypal-update.xyz"

def test_url_anchor_mismatch_detection():
    html_body = '<a href="http://evil-attacker.net/login">https://secure.bankofamerica.com/login</a>'
    urls = extract_and_analyze_urls("Click here to log in", html_body)
    assert len(urls) >= 1
    mismatch_url = next((u for u in urls if u.domain == "evil-attacker.net"), None)
    assert mismatch_url is not None
    assert mismatch_url.text_mismatch is True
    assert mismatch_url.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

def test_raw_ip_url_detection():
    url_obj = analyze_single_url("http://198.51.100.42:8080/track.php")
    assert url_obj.has_ip_host is True
    assert url_obj.has_unusual_port is True
    assert url_obj.is_https is False
    assert url_obj.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

def test_brand_spoofing_and_urgency():
    raw_email = """From: Microsoft Account Team <alert@microsoft-security-alert.xyz>
To: employee@corp.com
Subject: URGENT: Your account will be locked within 24 hours
Reply-To: phisher@external-mail.net

Dear Customer,
Immediate action required. Your account will be permanently deleted unless verified.
Please enter your password to confirm identity:
http://microsoft-verify-login.xyz/login
"""
    parsed = EmailParser.parse_raw_message(raw_email)
    assert parsed.sender_name == "Microsoft Account Team"
    assert parsed.sender_domain == "microsoft-security-alert.xyz"
    assert parsed.reply_to_domain == "external-mail.net"

    risk, findings = evaluate_email_security(parsed)
    
    # Verify risk score is CRITICAL
    assert risk.score >= 71
    assert risk.level == RiskLevel.CRITICAL

    # Verify specific findings triggered
    finding_titles = [f.title for f in findings]
    assert any("Brand Display Name Spoofing" in t for t in finding_titles)
    assert any("Reply-To Domain Mismatch" in t for t in finding_titles)
    assert any("Urgency" in t for t in finding_titles)
    assert any("Credential" in t for t in finding_titles)

    # Verify each finding has "Why?" and "What should I do?"
    for f in findings:
        assert len(f.why) > 15
        assert len(f.what_to_do) > 15

@pytest.mark.asyncio
async def test_ai_synthesizer_offline():
    raw_email = """From: Security Alert <service@bank-notice.com>
Subject: Action Required: Update your credentials
Body:
Please update your login credentials immediately to avoid suspension.
https://secure-bank-login.com/auth
"""
    parsed = EmailParser.parse_raw_message(raw_email)
    risk, findings = evaluate_email_security(parsed)
    ai_assessment = await SecurityExplainer.generate_assessment(parsed, risk, findings)

    assert ai_assessment.summary is not None
    assert len(ai_assessment.threat_narrative) > 20
    assert len(ai_assessment.recommended_actions) >= 1
    assert ai_assessment.confidence == "HIGH"

def test_clean_benign_email():
    clean_email = """From: GitHub Notifications <notifications@github.com>
To: user@example.com
Subject: New issue comment on repository
Date: Mon, 10 Aug 2026 12:00:00 +0000

Hi user,
A new comment was added to issue #42.
You can view the comment at https://github.com/org/repo/issues/42.

Best,
GitHub Support
"""
    parsed = EmailParser.parse_raw_message(clean_email)
    risk, findings = evaluate_email_security(parsed)
    
    # Should be LOW risk
    assert risk.level == RiskLevel.LOW
    assert risk.score <= 20
