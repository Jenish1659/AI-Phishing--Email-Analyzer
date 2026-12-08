from typing import List, Tuple, Dict
from app.engine.models import ParsedEmail, Finding, RiskScore, RiskLevel, FindingSeverity
from app.engine.sender_rules import analyze_sender
from app.engine.domain_rules import analyze_domains
from app.engine.url_rules import analyze_urls
from app.engine.content_rules import analyze_content
from app.engine.header_rules import analyze_headers
from app.engine.quishing_rules import analyze_quishing

def evaluate_email_security(email: ParsedEmail) -> Tuple[RiskScore, List[Finding]]:
    all_findings: List[Finding] = []
    
    # 1. Run all rule modules
    all_findings.extend(analyze_sender(email))
    all_findings.extend(analyze_domains(email))
    all_findings.extend(analyze_urls(email))
    all_findings.extend(analyze_content(email))
    all_findings.extend(analyze_headers(email))
    all_findings.extend(analyze_quishing(email))

    # 2. Deduplicate findings by ID
    unique_findings: List[Finding] = []
    seen_ids = set()
    for f in all_findings:
        if f.id not in seen_ids:
            seen_ids.add(f.id)
            unique_findings.append(f)

    # 3. Calculate category breakdown
    breakdown: Dict[str, int] = {
        "SENDER": 0,
        "DOMAIN": 0,
        "URL": 0,
        "SUBJECT": 0,
        "CONTENT": 0,
        "HEADER": 0,
        "ATTACHMENT": 0,
        "QUISHING": 0
    }
    
    raw_sum = 0
    has_critical = False
    has_high = False

    for f in unique_findings:
        breakdown[f.category.value] = breakdown.get(f.category.value, 0) + f.points
        raw_sum += f.points
        if f.severity == FindingSeverity.CRITICAL:
            has_critical = True
        elif f.severity == FindingSeverity.HIGH:
            has_high = True

    # 4. Calibrated Score Calculation
    # Apply logarithmic/tapered scaling to prevent unbounded sum, with severity floor guarantees
    if raw_sum == 0:
        calculated_score = 5 # baseline clean score
    else:
        # Scale score up to 100
        calculated_score = min(100, raw_sum)

    # Ensure severity minimums align with risk classification:
    # 71-100: CRITICAL, 41-70: HIGH, 21-40: MEDIUM, 0-20: LOW
    if has_critical and calculated_score < 75:
        calculated_score = 75
    elif has_high and calculated_score < 45:
        calculated_score = 45

    # Determine risk level
    if calculated_score >= 71:
        risk_level = RiskLevel.CRITICAL
    elif calculated_score >= 41:
        risk_level = RiskLevel.HIGH
    elif calculated_score >= 21:
        risk_level = RiskLevel.MEDIUM
    else:
        risk_level = RiskLevel.LOW

    # Sort findings by severity (CRITICAL first, then HIGH, MEDIUM, LOW)
    severity_order = {
        FindingSeverity.CRITICAL: 0,
        FindingSeverity.HIGH: 1,
        FindingSeverity.MEDIUM: 2,
        FindingSeverity.LOW: 3
    }
    unique_findings.sort(key=lambda x: severity_order.get(x.severity, 4))

    risk_score = RiskScore(
        score=calculated_score,
        level=risk_level,
        breakdown=breakdown,
        total_findings=len(unique_findings)
    )

    return risk_score, unique_findings
