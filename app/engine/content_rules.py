import re
from typing import List
from app.engine.models import ParsedEmail, Finding, FindingCategory, FindingSeverity

URGENT_SUBJECT_PATTERNS = [
    r'\burgent\b', r'\bimmediate(?:\s+action)?\b', r'\bfinal\s+warning\b',
    r'\baccount\s+(?:suspended|locked|terminated|blocked|disabled)\b',
    r'\baction\s+required\b', r'\bsecurity\s+alert\b', r'\bunauthorized\s+access\b',
    r'\bverify\s+your\s+account\b', r'\bwithin\s+\d+\s*(?:hours|hrs|minutes)\b',
    r'\bimportant\s+notice\b', r'\bpayment\s+(?:failed|overdue|declined)\b',
    r'\blast\s+chance\b', r'\bcritical\s+update\b'
]

BODY_URGENCY_PATTERNS = [
    r'\bwithin\s+(?:24|12|48)\s+hours\b',
    r'\bimmediate(?:ly)?\s+(?:verify|action|attention|update|confirm)\b',
    r'\bpermanently\s+(?:deleted|suspended|closed|disabled)\b',
    r'\bfailure\s+to\s+(?:respond|comply|verify|update)\b',
    r'\baccount\s+will\s+be\s+(?:terminated|restricted|locked|closed)\b',
    r'\bact\s+now\b',
    r'\byour\s+access\s+will\s+expire\b',
    r'\bprevent\s+(?:interruption|suspension|deletion)\b'
]

CREDENTIAL_HARVEST_PATTERNS = [
    r'\b(?:enter|provide|type|submit)\s+(?:your\s+)?password\b',
    r'\b(?:verify|confirm|validate)\s+(?:your\s+)?(?:account|identity|credentials|information)\b',
    r'\bclick\s+(?:here|the\s+link\s+below)\s+to\s+(?:verify|login|log\s+in|sign\s+in|update|unlock)\b',
    r'\b(?:reset|update)\s+(?:your\s+)?(?:security\s+)?(?:password|credentials|login)\b',
    r'\bre-authenticate\s+your\s+(?:session|account)\b',
    r'\bkeep\s+your\s+current\s+password\b',
    r'\bunlock\s+your\s+(?:locked\s+)?account\b'
]

FINANCIAL_SCAM_PATTERNS = [
    r'\b(?:wire|bank)\s+transfer\b',
    r'\b(?:gift\s+card|apple\s+card|google\s+play\s+card|steam\s+card)\b',
    r'\b(?:bitcoin|cryptocurrency|crypto\s+wallet|btc\s+address)\b',
    r'\b(?:update|change)\s+(?:your\s+)?(?:banking|direct\s+deposit|payroll)\s+details\b',
    r'\b(?:unpaid|overdue)\s+invoice\b',
    r'\bpayment\s+declined\b',
    r'\bcredit\s+card\s+(?:expired|declined|verification|update)\b',
    r'\bconfirm\s+your\s+billing\b'
]

GENERIC_GREETINGS = [
    r'\bdear\s+customer\b', r'\bdear\s+user\b', r'\bdear\s+client\b',
    r'\bdear\s+account\s+holder\b', r'\bvalued\s+customer\b',
    r'\battention:\s+account\s+holder\b', r'\bhello\s+user\b'
]

def analyze_content(email: ParsedEmail) -> List[Finding]:
    findings: List[Finding] = []
    
    subject = (email.subject or "").strip()
    subject_lower = subject.lower()
    body = (email.body_text or "").strip()
    body_lower = body.lower()
    full_text = f"{subject}\n{body}"
    full_text_lower = full_text.lower()

    # 1. Subject Urgency & Coercion
    matched_subject_urgency = []
    for pat in URGENT_SUBJECT_PATTERNS:
        match = re.search(pat, subject_lower)
        if match:
            matched_subject_urgency.append(match.group(0))

    if matched_subject_urgency:
        findings.append(Finding(
            id="CONTENT-001",
            category=FindingCategory.SUBJECT,
            severity=FindingSeverity.HIGH,
            title="High-Urgency / Threatening Language in Subject",
            description=f"Subject contains psychological urgency cues: '{', '.join(matched_subject_urgency)}'.",
            why="Phishing actors induce psychological panic and time pressure so victims click impulsively without critically inspecting the message.",
            what_to_do="Pause and evaluate. Authentic organizations provide reasonable notice and do not demand panic actions under tight deadlines.",
            points=20,
            evidence=f"Subject: '{subject}'"
        ))

    # Check ALL CAPS in subject (if subject is substantial)
    if len(subject) > 10 and subject.isupper():
        findings.append(Finding(
            id="CONTENT-002",
            category=FindingCategory.SUBJECT,
            severity=FindingSeverity.LOW,
            title="ALL CAPS Subject Line",
            description="The entire subject line is capitalized to maximize visual urgency and distraction.",
            why="Capitalized subject lines simulate synthetic alarms to trigger quick emotional reactions.",
            what_to_do="Inspect the sender details thoroughly before opening or acting on the message.",
            points=5,
            evidence=subject
        ))

    # 2. Body Urgency & Pressure
    matched_body_urgency = []
    for pat in BODY_URGENCY_PATTERNS:
        match = re.search(pat, body_lower)
        if match:
            matched_body_urgency.append(match.group(0))

    if matched_body_urgency:
        findings.append(Finding(
            id="CONTENT-003",
            category=FindingCategory.CONTENT,
            severity=FindingSeverity.HIGH,
            title="Coercive Deadlines or Threat of Account Loss",
            description=f"The email body enforces strict deadlines or negative consequences ('{', '.join(matched_body_urgency[:2])}').",
            why="Creating artificial scarcity and fear of penalty (e.g. permanent account deletion within 24 hours) is a staple social engineering tactic.",
            what_to_do="Contact the official customer support directly through independent channels to verify whether your account truly requires attention.",
            points=20,
            evidence=", ".join(matched_body_urgency[:3])
        ))

    # 3. Credential Harvesting Requests
    matched_cred_requests = []
    for pat in CREDENTIAL_HARVEST_PATTERNS:
        match = re.search(pat, body_lower)
        if match:
            matched_cred_requests.append(match.group(0))

    if matched_cred_requests:
        findings.append(Finding(
            id="CONTENT-004",
            category=FindingCategory.CONTENT,
            severity=FindingSeverity.CRITICAL,
            title="Credential Verification / Password Harvesting Trigger",
            description=f"The email solicits credential re-entry or password verification: '{', '.join(matched_cred_requests[:2])}'.",
            why="Direct requests to submit passwords, verify logins, or follow authentication links via email are the primary objective of credential theft operations.",
            what_to_do="Never provide credentials or passwords via links received in emails. Always navigate directly to the verified service portal.",
            points=30,
            evidence=", ".join(matched_cred_requests[:3])
        ))

    # 4. Financial Demands / Wire / Payment Diversion
    matched_financial = []
    for pat in FINANCIAL_SCAM_PATTERNS:
        match = re.search(pat, body_lower)
        if match:
            matched_financial.append(match.group(0))

    if matched_financial:
        findings.append(Finding(
            id="CONTENT-005",
            category=FindingCategory.CONTENT,
            severity=FindingSeverity.HIGH,
            title="Financial Demand, Wire Request, or Payment Alert",
            description=f"The message references high-risk financial actions ('{', '.join(matched_financial[:2])}').",
            why="Business Email Compromise (BEC) and invoice redirection schemes solicit immediate funds transfers, gift cards, or banking modifications.",
            what_to_do="Strictly verify all financial, wire, or billing changes via a secondary, out-of-band communication channel (e.g. phone call).",
            points=25,
            evidence=", ".join(matched_financial[:3])
        ))

    # 5. Dangerous or Suspicious Attachments
    if email.attachments:
        dangerous_att = [a for a in email.attachments if a.is_dangerous]
        if dangerous_att:
            sample = dangerous_att[0]
            findings.append(Finding(
                id="ATTACHMENT-001",
                category=FindingCategory.ATTACHMENT,
                severity=FindingSeverity.CRITICAL,
                title="Potentially Malicious Executable/Macro Attachment",
                description=f"Attached file '{sample.filename}' ({sample.extension}) is a recognized executable or macro-enabled format ({sample.reason}).",
                why="Attackers disguise malware as invoices, résumés, or shipping receipts using executable scripts, ISO images, or macro-enabled documents.",
                what_to_do="DO NOT download, open, or extract this attachment. Submit it to your cybersecurity incident response team.",
                points=40,
                evidence=f"File: {sample.filename} | Type: {sample.content_type} | Reason: {sample.reason}"
            ))
        else:
            # Non-dangerous attachment mentioned with urgency
            if matched_subject_urgency or matched_body_urgency:
                findings.append(Finding(
                    id="ATTACHMENT-002",
                    category=FindingCategory.ATTACHMENT,
                    severity=FindingSeverity.MEDIUM,
                    title="Attachment Paired with High-Urgency Call to Action",
                    description="The email contains file attachments in conjunction with urgent demands to review or open.",
                    why="Attackers pair urgent pretexts with attachments to encourage reckless opening of weaponized files.",
                    what_to_do="Scan the attachment with an up-to-date antivirus engine or sandbox before opening.",
                    points=15,
                    evidence=", ".join(a.filename for a in email.attachments[:3])
                ))

    # 6. Generic / Impersonal Greeting
    matched_greeting = []
    for pat in GENERIC_GREETINGS:
        match = re.search(pat, body_lower)
        if match:
            matched_greeting.append(match.group(0))

    if matched_greeting:
        findings.append(Finding(
            id="CONTENT-006",
            category=FindingCategory.CONTENT,
            severity=FindingSeverity.LOW,
            title="Generic or Impersonal Greeting",
            description=f"The sender uses a broad greeting ('{matched_greeting[0]}') rather than addressing you by your actual name.",
            why="Mass phishing campaigns blast identical lure templates to millions of recipients without specific personalization.",
            what_to_do="Legitimate banks and providers usually address you by your registered account name.",
            points=10,
            evidence=matched_greeting[0]
        ))

    return findings
