import re
import io
import base64
from typing import List, Optional, Tuple
from PIL import Image
import zxingcpp

from app.engine.models import QRCodeFinding
from app.parser.url_extractor import defang_url, analyze_single_url

BASE64_IMAGE_REGEX = re.compile(
    r'<img[^>]+src=["\']data:image/([a-zA-Z0-9\+\-]+);base64,([a-zA-Z0-9+/=]+)["\']',
    re.IGNORECASE
)

def decode_qr_from_bytes(image_bytes: bytes, source_label: str) -> List[QRCodeFinding]:
    """
    Attempts to detect and decode any QR codes from raw image bytes using zxing-cpp.
    """
    findings: List[QRCodeFinding] = []
    if not image_bytes or len(image_bytes) < 32:
        return findings

    try:
        pil_img = Image.open(io.BytesIO(image_bytes))
        # Ensure image is in RGB or Grayscale mode
        if pil_img.mode not in ("RGB", "L"):
            pil_img = pil_img.convert("RGB")

        # Read barcodes/QR codes
        barcodes = zxingcpp.read_barcodes(pil_img)
        for b in barcodes:
            raw_text = (b.text or "").strip()
            if not raw_text:
                continue

            is_url = bool(re.match(r'^(?:https?|ftp)://|[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}(?:/[^\s]*)?', raw_text, re.IGNORECASE))
            defanged = defang_url(raw_text) if is_url else raw_text

            url_analysis = None
            if is_url:
                url_analysis = analyze_single_url(raw_text, anchor_text=f"QR Code in {source_label}")

            # Generate small base64 preview thumbnail if possible (max 120x120)
            preview_base64 = None
            try:
                thumb = pil_img.copy()
                thumb.thumbnail((120, 120))
                buf = io.BytesIO()
                thumb.save(buf, format="PNG")
                preview_base64 = base64.b64encode(buf.getvalue()).decode("ascii")
            except Exception:
                pass

            findings.append(QRCodeFinding(
                source=source_label,
                decoded_text=raw_text,
                defanged_text=defanged,
                is_url=is_url,
                url_analysis=url_analysis,
                image_preview_base64=preview_base64
            ))

    except Exception:
        pass

    return findings

def scan_html_for_qr_codes(html_body: str) -> List[QRCodeFinding]:
    """
    Scans an HTML body for embedded base64 images and inspects each for QR codes.
    """
    findings: List[QRCodeFinding] = []
    if not html_body:
        return findings

    matches = BASE64_IMAGE_REGEX.findall(html_body)
    for idx, (img_type, b64_str) in enumerate(matches, 1):
        try:
            raw_bytes = base64.b64decode(b64_str)
            label = f"Inline Embedded Image #{idx} ({img_type.upper()})"
            findings.extend(decode_qr_from_bytes(raw_bytes, label))
        except Exception:
            continue

    return findings

def scan_attachment_for_qr_codes(file_bytes: bytes, filename: str) -> List[QRCodeFinding]:
    """
    Scans an attachment file (if an image format) for QR codes.
    """
    ext = ("." + filename.split(".")[-1].lower()) if "." in filename else ""
    if ext in (".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".tiff"):
        label = f"Attached Image: {filename}"
        return decode_qr_from_bytes(file_bytes, label)
    return []
