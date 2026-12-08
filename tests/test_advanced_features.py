import pytest
import io
import base64
from PIL import Image
import zxingcpp
from fastapi.testclient import TestClient

from app.main import app
from app.parser.qr_detector import decode_qr_from_bytes, scan_html_for_qr_codes
from app.parser.transit_analyzer import parse_transit_hops
from app.parser.email_parser import EmailParser
from app.engine.scoring import evaluate_email_security
from app.engine.models import RiskLevel, FindingCategory
from app.engine.yara_generator import generate_yara_rule, generate_ioc_bundle

client = TestClient(app)

def test_qr_code_decoding_roundtrip():
    test_target = "https://secure-login.corporate-auth.xyz/verify?id=99281"
    # Create QR barcode
    barcode = zxingcpp.create_barcode(test_target, zxingcpp.BarcodeFormat.QRCode)
    img_array = zxingcpp.write_barcode_to_image(barcode)
    pil_img = Image.fromarray(img_array)
    buf = io.BytesIO()
    pil_img.save(buf, format="PNG")
    raw_bytes = buf.getvalue()

    findings = decode_qr_from_bytes(raw_bytes, "test_qr.png")
    assert len(findings) == 1
    qr = findings[0]
    assert qr.is_url is True
    assert qr.decoded_text == test_target
    assert "[.]" in qr.defanged_text
    assert qr.url_analysis is not None
    assert qr.url_analysis.domain == "secure-login.corporate-auth.xyz"

def test_scan_html_base64_qr():
    test_target = "https://phishing-site.top/mfa"
    barcode = zxingcpp.create_barcode(test_target, zxingcpp.BarcodeFormat.QRCode)
    img_array = zxingcpp.write_barcode_to_image(barcode)
    pil_img = Image.fromarray(img_array)
    buf = io.BytesIO()
    pil_img.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    html = f'<div><p>Scan here:</p><img src="data:image/png;base64,{b64}" /></div>'
    findings = scan_html_for_qr_codes(html)
    assert len(findings) == 1
    assert findings[0].decoded_text == test_target

def test_transit_hops_parser():
    received_headers = [
        # Top = Most recent
        "from mail-relay02.dest.com ([10.0.0.5]) by edge.dest.com with ESMTPS id xyz1; Sat, 19 Sep 2026 12:05:00 +0000",
        # Middle relay
        "from relay.internet-mta.net ([198.51.100.12]) by mail-relay02.dest.com with ESMTPS id xyz2; Sat, 19 Sep 2026 12:04:30 +0000",
        # Bottom = Originating
        "from client-submission.orig.com ([203.0.113.88]) by relay.internet-mta.net with SMTP id xyz3; Sat, 19 Sep 2026 12:00:00 +0000"
    ]

    transit = parse_transit_hops(received_headers)
    assert transit.total_hops == 3
    # Hop 1 must be the originating (bottom header)
    assert transit.hops[0].hop_number == 1
    assert transit.hops[0].from_ip == "203.0.113.88"
    assert transit.hops[0].is_private_ip is False
    assert transit.hops[0].is_tls is False

    # Hop 2
    assert transit.hops[1].hop_number == 2
    assert transit.hops[1].delay_seconds == 270 # 4m30s
    assert transit.hops[1].is_tls is True

    # Hop 3 (Edge)
    assert transit.hops[2].hop_number == 3
    assert transit.hops[2].is_private_ip is True # 10.0.0.5 is private

def test_quishing_sample_e2e():
    sample_path = "samples/06_quishing_mfa_reset.eml"
    content = open(sample_path, "rb").read()
    parsed = EmailParser.parse_raw_message(content)

    assert len(parsed.qr_codes) >= 1
    assert parsed.qr_codes[0].is_url is True
    assert parsed.transit is not None
    assert parsed.transit.total_hops == 3

    risk, findings = evaluate_email_security(parsed)
    assert risk.level == RiskLevel.CRITICAL
    assert risk.score == 100

    quish_findings = [f for f in findings if f.category == FindingCategory.QUISHING]
    assert len(quish_findings) >= 1

def test_yara_and_ioc_generation():
    sample_path = "samples/06_quishing_mfa_reset.eml"
    content = open(sample_path, "rb").read()
    response = client.post("/api/analyze/file", files={"file": ("test_quish.eml", content, "message/rfc822")})
    assert response.status_code == 200
    report_data = response.json()
    report_id = report_data["id"]

    # Verify YARA endpoint
    yara_resp = client.get(f"/api/analysis/{report_id}/yara")
    assert yara_resp.status_code == 200
    yara_json = yara_resp.json()
    assert "rule Phishing_Campaign_" in yara_json["yara_rule"]
    assert "condition:" in yara_json["yara_rule"]

    # Verify IOC endpoint
    ioc_resp = client.get(f"/api/analysis/{report_id}/iocs")
    assert ioc_resp.status_code == 200
    ioc_data = ioc_resp.json()
    assert "senders" in ioc_data
    assert "domains" in ioc_data
    assert "defanged_text" in ioc_data
    assert "## Senders:" in ioc_data["defanged_text"]
