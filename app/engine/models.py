from enum import Enum
from typing import List, Dict, Optional, Any
from pydantic import BaseModel, Field

class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class FindingCategory(str, Enum):
    SENDER = "SENDER"
    DOMAIN = "DOMAIN"
    URL = "URL"
    SUBJECT = "SUBJECT"
    CONTENT = "CONTENT"
    HEADER = "HEADER"
    ATTACHMENT = "ATTACHMENT"
    QUISHING = "QUISHING"

class FindingSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class Finding(BaseModel):
    id: str
    category: FindingCategory
    severity: FindingSeverity
    title: str
    description: str
    why: str
    what_to_do: str
    points: int = 0
    evidence: Optional[str] = None

class URLAnalysis(BaseModel):
    url: str
    defanged_url: str
    anchor_text: Optional[str] = None
    domain: str = ""
    scheme: str = ""
    is_https: bool = False
    has_ip_host: bool = False
    has_unusual_port: bool = False
    is_shortener: bool = False
    is_length_excessive: bool = False
    has_suspicious_keywords: bool = False
    text_mismatch: bool = False
    risk_level: RiskLevel = RiskLevel.LOW
    risk_score: int = 0
    flags: List[str] = []

class QRCodeFinding(BaseModel):
    source: str                          # e.g. "inline_image_1", "attachment: qr_code.png"
    decoded_text: str                    # Raw decoded content
    defanged_text: str                   # Defanged version
    is_url: bool = False
    url_analysis: Optional[URLAnalysis] = None
    image_preview_base64: Optional[str] = None

class TransitHop(BaseModel):
    hop_number: int                      # 1 = Originating MTA, 2 = Next relay...
    from_host: str = ""
    from_ip: str = ""
    by_host: str = ""
    protocol: str = ""                   # e.g. ESMTPS, SMTP, HTTP
    is_tls: bool = False
    timestamp_raw: str = ""
    timestamp_iso: Optional[str] = None
    delay_seconds: int = 0               # Delay since previous hop
    is_private_ip: bool = False
    flags: List[str] = []

class TransitAnalysis(BaseModel):
    total_hops: int = 0
    originating_ip: str = ""
    originating_host: str = ""
    originating_is_private: bool = False
    total_transit_seconds: int = 0
    all_encrypted_tls: bool = True
    hops: List[TransitHop] = []
    anomalies: List[str] = []

class AttachmentInfo(BaseModel):
    filename: str
    extension: str
    size: int = 0
    content_type: str = ""
    is_dangerous: bool = False
    reason: Optional[str] = None
    sha256: str = ""
    md5: str = ""

class ParsedEmail(BaseModel):
    sender_raw: str = ""
    sender_name: str = ""
    sender_email: str = ""
    sender_domain: str = ""
    recipient_raw: str = ""
    recipient_email: str = ""
    reply_to: Optional[str] = None
    reply_to_email: Optional[str] = None
    reply_to_domain: Optional[str] = None
    subject: str = ""
    date: Optional[str] = None
    body_text: str = ""
    body_html: Optional[str] = None
    headers: Dict[str, str] = {}
    urls: List[URLAnalysis] = []
    attachments: List[AttachmentInfo] = []
    qr_codes: List[QRCodeFinding] = []
    transit: Optional[TransitAnalysis] = None

class RiskScore(BaseModel):
    score: int = Field(ge=0, le=100)
    level: RiskLevel
    breakdown: Dict[str, int] = {}
    total_findings: int = 0

class AIAssessment(BaseModel):
    summary: str
    threat_narrative: str
    key_risks: List[str] = []
    recommended_actions: List[str] = []
    confidence: str = "HIGH"
    provider: str = "Expert Intelligence Engine"

class AnalysisReport(BaseModel):
    id: str
    created_at: str
    email: ParsedEmail
    findings: List[Finding]
    risk: RiskScore
    ai_assessment: AIAssessment
    yara_rule: Optional[str] = None
