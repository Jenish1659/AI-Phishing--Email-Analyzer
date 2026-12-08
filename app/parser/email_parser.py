import re
import email
import email.policy
import email.utils
import hashlib
from email.header import decode_header
from typing import Dict, List, Optional, Tuple
from app.engine.models import ParsedEmail, AttachmentInfo, QRCodeFinding, TransitAnalysis
from app.parser.url_extractor import extract_and_analyze_urls
from app.parser.qr_detector import scan_html_for_qr_codes, scan_attachment_for_qr_codes
from app.parser.transit_analyzer import parse_transit_hops

DANGEROUS_EXTENSIONS = {
    ".exe": "Executable binary file",
    ".scr": "Screensaver executable often used to deploy malware",
    ".vbs": "VBScript executable script",
    ".vbe": "Encoded VBScript file",
    ".js": "JavaScript script capable of executing Windows Script Host",
    ".jse": "Encoded JavaScript script",
    ".bat": "Windows batch command script",
    ".cmd": "Windows command script",
    ".ps1": "PowerShell automation script",
    ".hta": "HTML Application with system execution privileges",
    ".cpl": "Control Panel extension binary",
    ".iso": "Disk image file commonly used to bypass Mark-of-the-Web",
    ".img": "Disk image container",
    ".xlsm": "Excel spreadsheet with embedded execution macros",
    ".docm": "Word document with embedded execution macros",
    ".pptm": "PowerPoint with embedded execution macros",
    ".jar": "Java executable archive",
    ".wsf": "Windows Script File",
    ".pif": "Program Information File shortcut executable"
}

def decode_mime_header(val: Optional[str]) -> str:
    """Decodes MIME encoded header strings (e.g. =?utf-8?B?...?=)."""
    if not val:
        return ""
    try:
        decoded_slices = decode_header(val)
        result = []
        for content, encoding in decoded_slices:
            if isinstance(content, bytes):
                result.append(content.decode(encoding or "utf-8", errors="replace"))
            else:
                result.append(str(content))
        return "".join(result).strip()
    except Exception:
        return str(val).strip()

def parse_email_address_domain(raw_addr: str) -> Tuple[str, str, str]:
    """
    Parses 'Display Name <user@domain.com>' into:
    (display_name, email_address, domain)
    """
    if not raw_addr:
        return ("", "", "")
    
    clean_raw = decode_mime_header(raw_addr)
    name, addr = email.utils.parseaddr(clean_raw)
    
    # In case parseaddr failed (e.g. raw email without brackets)
    if not addr and "@" in clean_raw:
        match = re.search(r'[\w\.\-\+]+@[\w\.\-]+', clean_raw)
        if match:
            addr = match.group(0)

    addr = addr.lower().strip()
    domain = ""
    if "@" in addr:
        domain = addr.split("@")[-1].strip().lower()
        
    return (name.strip(), addr, domain)

def parse_pasted_text_headers_and_body(text: str) -> Tuple[Dict[str, str], str]:
    """
    Intelligently extracts headers like 'From:', 'Subject:', 'To:', 'Reply-To:'
    from user-pasted text, separating them from the email body.
    """
    lines = text.splitlines()
    headers: Dict[str, str] = {}
    body_lines: List[str] = []
    in_headers = True

    header_regex = re.compile(r'^(from|to|subject|reply-to|date|cc|bcc):\s*(.*)$', re.IGNORECASE)

    for i, line in enumerate(lines):
        line_stripped = line.strip()
        if in_headers:
            if not line_stripped:
                # Empty line usually separates headers from body
                in_headers = False
                continue
            match = header_regex.match(line_stripped)
            if match:
                key = match.group(1).capitalize()
                val = match.group(2).strip()
                headers[key] = val
            else:
                # If the line does not match standard header pattern and we already found at least one header
                if headers:
                    in_headers = False
                    body_lines.append(line)
                else:
                    # No headers found yet, entire text is body
                    in_headers = False
                    body_lines.append(line)
        else:
            body_lines.append(line)

    body_text = "\n".join(body_lines).strip()
    return headers, body_text

class EmailParser:
    @staticmethod
    def parse_raw_message(raw_content: bytes | str) -> ParsedEmail:
        """
        Parses an email from either raw RFC 822 bytes/string or pasted text.
        """
        if isinstance(raw_content, bytes):
            # Attempt RFC822 parsing with default policy
            try:
                msg = email.message_from_bytes(raw_content, policy=email.policy.default)
                return EmailParser._parse_email_message(msg)
            except Exception:
                # Fallback to string decoding
                raw_str = raw_content.decode("utf-8", errors="replace")
        else:
            raw_str = raw_content

        # Check if it looks like a standard RFC 822 format or user pasted format
        try:
            # If it has standard MIME or header blocks
            if ("Received:" in raw_str or "MIME-Version:" in raw_str or "Content-Type:" in raw_str) and "\n\n" in raw_str:
                msg = email.message_from_string(raw_str, policy=email.policy.default)
                return EmailParser._parse_email_message(msg)
        except Exception:
            pass

        # Fallback to smart text parser
        return EmailParser._parse_pasted_text(raw_str)

    @staticmethod
    def _parse_email_message(msg) -> ParsedEmail:
        """Extracts structured fields from an email.message.Message object."""
        # 1. Sender
        raw_from = decode_mime_header(str(msg.get("From", "")))
        from_name, from_email, from_domain = parse_email_address_domain(raw_from)

        # 2. Recipient
        raw_to = decode_mime_header(str(msg.get("To", "")))
        to_name, to_email, to_domain = parse_email_address_domain(raw_to)

        # 3. Reply-To
        raw_reply = decode_mime_header(str(msg.get("Reply-To", "")))
        reply_name, reply_email, reply_domain = parse_email_address_domain(raw_reply) if raw_reply else ("", "", "")

        # 4. Subject & Date
        subject = decode_mime_header(str(msg.get("Subject", "")))
        date = decode_mime_header(str(msg.get("Date", "")))

        # 5. Extract body and attachments
        body_text_parts: List[str] = []
        body_html_parts: List[str] = []
        attachments: List[AttachmentInfo] = []
        qr_codes: List[QRCodeFinding] = []

        if msg.is_multipart():
            for part in msg.walk():
                content_disposition = str(part.get("Content-Disposition", ""))
                content_type = part.get_content_type()
                filename = part.get_filename()
                payload = part.get_payload(decode=True)

                if filename or "attachment" in content_disposition:
                    clean_filename = decode_mime_header(filename or "unnamed_attachment")
                    ext = "." + clean_filename.split(".")[-1].lower() if "." in clean_filename else ""
                    size = len(payload) if payload else 0
                    is_dang = ext in DANGEROUS_EXTENSIONS
                    danger_reason = DANGEROUS_EXTENSIONS.get(ext)
                    sha256 = hashlib.sha256(payload).hexdigest() if payload else ""
                    md5 = hashlib.md5(payload).hexdigest() if payload else ""

                    attachments.append(AttachmentInfo(
                        filename=clean_filename,
                        extension=ext,
                        size=size,
                        content_type=content_type,
                        is_dangerous=is_dang,
                        reason=danger_reason,
                        sha256=sha256,
                        md5=md5
                    ))

                    # Scan image attachments for QR codes
                    if payload and ext in (".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"):
                        qr_codes.extend(scan_attachment_for_qr_codes(payload, clean_filename))
                elif content_type == "text/plain":
                    try:
                        content = part.get_content()
                        if isinstance(content, str):
                            body_text_parts.append(content)
                    except Exception:
                        if payload:
                            body_text_parts.append(payload.decode("utf-8", errors="replace"))
                elif content_type == "text/html":
                    try:
                        content = part.get_content()
                        if isinstance(content, str):
                            body_html_parts.append(content)
                    except Exception:
                        if payload:
                            body_html_parts.append(payload.decode("utf-8", errors="replace"))
                elif content_type.startswith("image/") and payload:
                    # Scan inline CID images
                    cid_name = part.get("Content-ID", "").strip("<>") or "inline_image"
                    qr_codes.extend(scan_attachment_for_qr_codes(payload, f"cid:{cid_name}"))
        else:
            content_type = msg.get_content_type()
            payload = msg.get_payload(decode=True)
            try:
                content = msg.get_content()
                if isinstance(content, str):
                    if content_type == "text/html":
                        body_html_parts.append(content)
                    else:
                        body_text_parts.append(content)
            except Exception:
                if payload:
                    decoded = payload.decode("utf-8", errors="replace")
                    if content_type == "text/html":
                        body_html_parts.append(decoded)
                    else:
                        body_text_parts.append(decoded)

        body_text = "\n".join(body_text_parts).strip()
        body_html = "\n".join(body_html_parts).strip() if body_html_parts else None

        # Scan HTML for embedded base64 QR codes
        if body_html:
            qr_codes.extend(scan_html_for_qr_codes(body_html))

        # 6. Extract key headers
        interesting_headers = [
            "Received", "Authentication-Results", "Return-Path", "Message-ID",
            "X-Mailer", "DKIM-Signature", "ARC-Authentication-Results"
        ]
        headers_dict: Dict[str, str] = {}
        for h in interesting_headers:
            val = msg.get(h)
            if val:
                headers_dict[h] = decode_mime_header(str(val))

        # Parse Transit Hops from all Received headers
        received_raw_list = [str(r) for r in msg.get_all("Received", [])]
        transit = parse_transit_hops(received_raw_list)

        # 7. Analyze URLs (including decoded URLs from QR codes)
        urls = extract_and_analyze_urls(body_text, body_html)
        for qr in qr_codes:
            if qr.is_url and qr.url_analysis:
                if not any(u.url.lower() == qr.url_analysis.url.lower() for u in urls):
                    urls.append(qr.url_analysis)

        return ParsedEmail(
            sender_raw=raw_from,
            sender_name=from_name,
            sender_email=from_email,
            sender_domain=from_domain,
            recipient_raw=raw_to,
            recipient_email=to_email,
            reply_to=raw_reply or None,
            reply_to_email=reply_email or None,
            reply_to_domain=reply_domain or None,
            subject=subject,
            date=date or None,
            body_text=body_text,
            body_html=body_html,
            headers=headers_dict,
            urls=urls,
            attachments=attachments,
            qr_codes=qr_codes,
            transit=transit
        )

    @staticmethod
    def _parse_pasted_text(raw_text: str) -> ParsedEmail:
        """Parses user-pasted plain text with optional inline headers."""
        headers, body_text = parse_pasted_text_headers_and_body(raw_text)

        raw_from = headers.get("From", "")
        from_name, from_email, from_domain = parse_email_address_domain(raw_from)

        raw_to = headers.get("To", "")
        to_name, to_email, to_domain = parse_email_address_domain(raw_to)

        raw_reply = headers.get("Reply-to", "")
        reply_name, reply_email, reply_domain = parse_email_address_domain(raw_reply) if raw_reply else ("", "", "")

        subject = headers.get("Subject", "")
        date = headers.get("Date", "")

        qr_codes = scan_html_for_qr_codes(body_text)
        urls = extract_and_analyze_urls(body_text, None)
        for qr in qr_codes:
            if qr.is_url and qr.url_analysis:
                if not any(u.url.lower() == qr.url_analysis.url.lower() for u in urls):
                    urls.append(qr.url_analysis)

        # Extract Received headers if pasted
        received_lines = [v for k, v in headers.items() if k.lower() == "received"]
        if not received_lines:
            # check raw text for Received: lines
            for line in raw_text.splitlines():
                if line.strip().lower().startswith("received:"):
                    received_lines.append(line.split(":", 1)[1].strip())
        transit = parse_transit_hops(received_lines)

        return ParsedEmail(
            sender_raw=raw_from,
            sender_name=from_name,
            sender_email=from_email,
            sender_domain=from_domain,
            recipient_raw=raw_to,
            recipient_email=to_email,
            reply_to=raw_reply or None,
            reply_to_email=reply_email or None,
            reply_to_domain=reply_domain or None,
            subject=subject,
            date=date or None,
            body_text=body_text,
            body_html=None,
            headers={k: v for k, v in headers.items() if k not in ("From", "To", "Subject", "Date")},
            urls=urls,
            attachments=[],
            qr_codes=qr_codes,
            transit=transit
        )
