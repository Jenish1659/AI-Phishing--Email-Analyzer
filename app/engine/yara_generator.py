import re
from typing import Dict, Any, List
from app.engine.models import AnalysisReport

def sanitize_yara_string(s: str) -> str:
    """Escapes special characters for YARA double-quoted strings."""
    if not s:
        return ""
    # Escape backslashes and double quotes
    clean = s.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", " ")
    return clean.strip()

def generate_yara_rule(report: AnalysisReport) -> str:
    """
    Generates a valid, production-ready YARA signature based on the analyzed email.
    """
    email = report.email
    risk = report.risk
    safe_id = re.sub(r'[^a-zA-Z0-9_]', '_', report.id)[:16]
    rule_name = f"Phishing_Campaign_{safe_id}"

    strings_block: List[str] = []
    string_conditions: List[str] = []

    # 1. Sender matching
    if email.sender_email:
        safe_sender = sanitize_yara_string(email.sender_email)
        strings_block.append(f'        $sender_addr = "{safe_sender}" nocase')
        string_conditions.append("$sender_addr")

    if email.sender_domain and email.sender_domain not in ("gmail.com", "yahoo.com", "outlook.com"):
        safe_domain = sanitize_yara_string(email.sender_domain)
        strings_block.append(f'        $sender_dom = "@{safe_domain}" nocase')
        string_conditions.append("$sender_dom")

    # 2. Subject matching
    if email.subject and len(email.subject.strip()) > 4:
        safe_subj = sanitize_yara_string(email.subject)
        strings_block.append(f'        $subject = "{safe_subj}" nocase')
        string_conditions.append("$subject")

    # 3. URL domains / hosts matching
    url_counter = 0
    for u in email.urls:
        if u.domain and u.risk_level.value in ("CRITICAL", "HIGH", "MEDIUM"):
            url_counter += 1
            safe_host = sanitize_yara_string(u.domain)
            strings_block.append(f'        $url_host_{url_counter} = "{safe_host}" nocase')
            if url_counter >= 4:
                break

    # 4. Attachment filenames / hashes
    att_counter = 0
    for att in email.attachments:
        if att.filename:
            att_counter += 1
            safe_fn = sanitize_yara_string(att.filename)
            strings_block.append(f'        $attachment_{att_counter} = "{safe_fn}" nocase')

    # 5. Phishing Lure phrases (from findings)
    lure_counter = 0
    for f in report.findings:
        if f.evidence and len(f.evidence) > 8 and len(f.evidence) < 80:
            if not any(kw in f.evidence for kw in ("@", "http", "Display Name")):
                lure_counter += 1
                safe_lure = sanitize_yara_string(f.evidence)
                strings_block.append(f'        $lure_phrase_{lure_counter} = "{safe_lure}" nocase')
                if lure_counter >= 3:
                    break

    # Build logical condition
    condition_parts = []
    if string_conditions:
        condition_parts.append(f"({' or '.join(string_conditions)})")

    secondary_conditions = []
    if url_counter > 0:
        secondary_conditions.append("1 of ($url_host_*)")
    if att_counter > 0:
        secondary_conditions.append("1 of ($attachment_*)")
    if lure_counter > 0:
        secondary_conditions.append("1 of ($lure_phrase_*)")

    if secondary_conditions:
        condition_parts.append(f"({' or '.join(secondary_conditions)})")

    if not condition_parts:
        condition_str = "any of them"
    elif len(condition_parts) == 1:
        condition_str = condition_parts[0]
    else:
        condition_str = " and ".join(condition_parts)

    strings_content = "\n".join(strings_block) if strings_block else '        $generic = "account verification" nocase'

    yara_code = f"""rule {rule_name}
{{
    meta:
        description = "Detects phishing email: {sanitize_yara_string(email.subject or 'Phishing Lure')}"
        author = "AI Phishing Analyzer SOC Engine"
        threat_level = "{risk.level.value}"
        risk_score = "{risk.score}/100"
        created_at = "{report.created_at}"
        reference_id = "{report.id}"

    strings:
{strings_content}

    condition:
        {condition_str}
}}
"""
    return yara_code

def generate_ioc_bundle(report: AnalysisReport) -> Dict[str, Any]:
    """
    Generates a structured multi-format IOC package for threat hunting and SIEMs.
    """
    email = report.email

    senders = list(filter(None, [email.sender_email, email.reply_to_email]))
    domains = set()
    if email.sender_domain:
        domains.add(email.sender_domain)
    if email.reply_to_domain:
        domains.add(email.reply_to_domain)
    for u in email.urls:
        if u.domain:
            domains.add(u.domain)

    ips = set()
    if email.transit and email.transit.originating_ip:
        ips.add(email.transit.originating_ip)
    for u in email.urls:
        if u.has_ip_host and u.domain:
            ips.add(u.domain)

    urls = [u.defanged_url for u in email.urls]
    hashes = []
    for att in email.attachments:
        if att.sha256:
            hashes.append({
                "filename": att.filename,
                "sha256": att.sha256,
                "md5": att.md5
            })

    # Defanged text summary
    text_lines = [
        f"# IOC Package - Report #{report.id[:8]}",
        f"# Risk: {report.risk.level.value} ({report.risk.score}/100)",
        f"# Subject: {email.subject}",
        "",
        "## Senders:",
        *([f"- {s}" for s in senders] if senders else ["- None"]),
        "",
        "## Domains:",
        *([f"- {d.replace('.', '[.]')}" for d in sorted(domains)] if domains else ["- None"]),
        "",
        "## IP Addresses:",
        *([f"- {ip.replace('.', '[.]')}" for ip in sorted(ips)] if ips else ["- None"]),
        "",
        "## Defanged URLs:",
        *([f"- {u}" for u in urls] if urls else ["- None"]),
        "",
        "## Attachment Hashes (SHA-256):",
        *([f"- {h['filename']}: {h['sha256']}" for h in hashes] if hashes else ["- None"])
    ]

    return {
        "report_id": report.id,
        "risk_level": report.risk.level.value,
        "risk_score": report.risk.score,
        "subject": email.subject,
        "senders": senders,
        "domains": list(domains),
        "ips": list(ips),
        "urls": urls,
        "attachment_hashes": hashes,
        "defanged_text": "\n".join(text_lines)
    }
