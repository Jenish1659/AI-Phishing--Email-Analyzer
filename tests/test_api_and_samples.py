import pytest
from pathlib import Path
from fastapi.testclient import TestClient
from app.main import app
from app.parser.email_parser import EmailParser
from app.engine.scoring import evaluate_email_security
from app.engine.models import RiskLevel

client = TestClient(app)

def test_samples_directory_files():
    samples_dir = Path(__file__).resolve().parent.parent / "samples"
    eml_files = list(samples_dir.glob("*.eml"))
    assert len(eml_files) >= 5

    results = {}
    for sample_path in eml_files:
        content = sample_path.read_bytes()
        parsed = EmailParser.parse_raw_message(content)
        risk, findings = evaluate_email_security(parsed)
        results[sample_path.name] = (risk.level, risk.score, len(findings))

    # Verify sample expectations:
    # 01_legitimate should be LOW risk
    assert results["01_legitimate_newsletter.eml"][0] == RiskLevel.LOW
    assert results["01_legitimate_newsletter.eml"][1] <= 20

    # 02_microsoft_credential_harvest should be CRITICAL
    assert results["02_microsoft_credential_harvest.eml"][0] == RiskLevel.CRITICAL
    assert results["02_microsoft_credential_harvest.eml"][1] >= 71

    # 03_urgent_payroll_wire_fraud should be HIGH or CRITICAL
    assert results["03_urgent_payroll_wire_fraud.eml"][0] in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    # 04_fake_package_delivery_link should be CRITICAL (due to anchor mismatch & raw IP)
    assert results["04_fake_package_delivery_link.eml"][0] == RiskLevel.CRITICAL

    # 05_lookalike_domain_spearphish should be CRITICAL or HIGH (due to Punycode & urgency)
    assert results["05_lookalike_domain_spearphish.eml"][0] in (RiskLevel.HIGH, RiskLevel.CRITICAL)

def test_api_text_analysis():
    payload = {
        "text": """From: Support <helpdesk@random-suspicious.xyz>
Subject: URGENT: Password reset required immediately
Body:
Click here to reset your credentials:
http://10.0.0.1/reset"""
    }
    response = client.post("/api/analyze/text", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert "risk" in data
    assert "findings" in data
    assert "ai_assessment" in data
    assert data["risk"]["score"] >= 41 # At least HIGH
    assert len(data["findings"]) > 0

def test_api_samples_endpoint():
    response = client.get("/api/samples")
    assert response.status_code == 200
    samples = response.json()
    assert len(samples) >= 5
    assert "title" in samples[0]
    assert "content" in samples[0]

def test_api_history_workflow():
    # Fetch initial history
    res = client.get("/api/history")
    assert res.status_code == 200
    initial_count = len(res.json())

    # Perform analysis
    analyze_res = client.post("/api/analyze/text", json={"text": "From: test@domain.com\nSubject: Hello\nBody: Just a normal greeting."})
    assert analyze_res.status_code == 200
    new_report = analyze_res.json()
    new_id = new_report["id"]

    # Verify history contains new item
    history_res = client.get("/api/history")
    assert history_res.status_code == 200
    assert len(history_res.json()) == initial_count + 1

    # Fetch individual item by ID
    item_res = client.get(f"/api/history/{new_id}")
    assert item_res.status_code == 200
    assert item_res.json()["id"] == new_id

    # Delete item
    del_res = client.delete(f"/api/history/{new_id}")
    assert del_res.status_code == 200
