import re
import urllib.parse
from html.parser import HTMLParser
from typing import List, Dict, Optional, Tuple
from app.engine.models import URLAnalysis, RiskLevel

# Standard URL regex matching http, https, ftp
URL_REGEX = re.compile(
    r'(?:https?|ftp)://[^\s/$.?#].[^\s]*|www\.[a-zA-Z0-9.\-]+(?:\.[a-zA-Z]{2,})[^\s]*',
    re.IGNORECASE
)

# IPv4 address matching
IPV4_REGEX = re.compile(
    r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
)

# Known URL shortener domains
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly", "goo.gl",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "v.gd", "clck.ru",
    "rb.gy", "s.id", "bl.ink"
}

# Suspicious keywords in URL path or parameters
SUSPICIOUS_URL_KEYWORDS = [
    "login", "signin", "sign-in", "log-in", "verify", "verification", "secure",
    "account", "banking", "update", "password", "credential", "auth", "authorize",
    "confirm", "wallet", "suspended", "security-check", "recover", "session",
    "redirect", "dest=", "url=", "continue="
]

def defang_url(url: str) -> str:
    """
    Safely defangs a URL to prevent accidental clicks:
    e.g., https://bad-site.com/login -> hxxps://bad-site[.]com/login
    """
    if not url:
        return ""
    defanged = url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace("ftp://", "fxp://")
    # Replace last dot in hostname or dots in domain with [.]
    parts = defanged.split("/", 3)
    if len(parts) > 2:
        host = parts[2]
        defanged_host = host.replace(".", "[.]")
        parts[2] = defanged_host
        return "/".join(parts)
    return defanged.replace(".", "[.]")

class HTMLAnchorExtractor(HTMLParser):
    """
    Safely extracts all <a> tags with their href and inner text.
    """
    def __init__(self):
        super().__init__()
        self.links: List[Tuple[str, str]] = [] # (href, anchor_text)
        self.current_href: Optional[str] = None
        self.current_text: List[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == 'a':
            attr_dict = dict(attrs)
            href = attr_dict.get('href', '')
            if href:
                self.current_href = href
                self.current_text = []

    def handle_data(self, data):
        if self.current_href is not None:
            self.current_text.append(data.strip())

    def handle_endtag(self, tag):
        if tag.lower() == 'a' and self.current_href is not None:
            anchor_text = " ".join(self.current_text).strip()
            self.links.append((self.current_href, anchor_text))
            self.current_href = None
            self.current_text = []

def extract_domain(url: str) -> str:
    """Extract domain lowercase without port."""
    if not url.startswith(("http://", "https://", "ftp://")):
        url = "http://" + url
    try:
        parsed = urllib.parse.urlparse(url)
        netloc = parsed.netloc or ""
        # Strip user:pass@ if present
        if "@" in netloc:
            netloc = netloc.split("@")[-1]
        # Strip port
        if ":" in netloc:
            netloc = netloc.split(":")[0]
        return netloc.lower().strip()
    except Exception:
        return ""

def analyze_single_url(raw_url: str, anchor_text: Optional[str] = None) -> URLAnalysis:
    """
    Inspects a single URL using heuristic properties without making network connections.
    """
    clean_url = raw_url.strip().strip("'\"<>")
    target_url = clean_url
    if not target_url.startswith(("http://", "https://", "ftp://")):
        target_url = "http://" + target_url

    parsed = urllib.parse.urlparse(target_url)
    scheme = parsed.scheme.lower()
    host = parsed.netloc.lower()
    
    # Strip userinfo
    if "@" in host:
        host = host.split("@")[-1]
    
    # Extract port
    port = None
    domain = host
    if ":" in host:
        domain_parts = host.split(":")
        domain = domain_parts[0]
        try:
            port = int(domain_parts[1])
        except ValueError:
            pass

    is_https = (scheme == "https")
    has_ip = bool(IPV4_REGEX.match(domain))
    has_unusual_port = bool(port and port not in (80, 443))
    is_shortener = domain in SHORTENER_DOMAINS
    is_long = len(clean_url) > 90
    
    # Check suspicious keywords in path and query
    url_lower = clean_url.lower()
    path_and_query = parsed.path.lower() + "?" + parsed.query.lower()
    has_suspicious_keywords = any(kw in path_and_query for kw in SUSPICIOUS_URL_KEYWORDS)

    # Check anchor text mismatch:
    # E.g. anchor says "https://paypal.com/login" but href goes to "evil-login.net"
    text_mismatch = False
    if anchor_text:
        anchor_domain = extract_domain(anchor_text)
        if anchor_domain and "." in anchor_domain:
            # If anchor looks like a domain or URL, compare it with destination domain
            if anchor_domain != domain and not domain.endswith("." + anchor_domain):
                text_mismatch = True

    # Calculate heuristic score for URL
    flags: List[str] = []
    url_score = 0

    if not is_https:
        flags.append("Insecure HTTP protocol")
        url_score += 15
    if has_ip:
        flags.append("IP address host instead of domain name")
        url_score += 35
    if has_unusual_port:
        flags.append(f"Non-standard network port ({port})")
        url_score += 20
    if is_shortener:
        flags.append(f"Known URL shortener ({domain}) hides true destination")
        url_score += 25
    if text_mismatch:
        flags.append(f"Anchor text ({anchor_text}) does not match destination domain ({domain})")
        url_score += 40
    if is_long:
        flags.append("Unusually long URL (>90 chars), possible hidden redirect/token")
        url_score += 15
    if has_suspicious_keywords:
        flags.append("Contains sensitive authentication/account keywords in path/parameters")
        url_score += 20

    # Classify URL risk
    if url_score >= 50:
        url_risk = RiskLevel.CRITICAL
    elif url_score >= 30:
        url_risk = RiskLevel.HIGH
    elif url_score >= 15:
        url_risk = RiskLevel.MEDIUM
    else:
        url_risk = RiskLevel.LOW

    return URLAnalysis(
        url=clean_url,
        defanged_url=defang_url(clean_url),
        anchor_text=anchor_text,
        domain=domain,
        scheme=scheme,
        is_https=is_https,
        has_ip_host=has_ip,
        has_unusual_port=has_unusual_port,
        is_shortener=is_shortener,
        is_length_excessive=is_long,
        has_suspicious_keywords=has_suspicious_keywords,
        text_mismatch=text_mismatch,
        risk_level=url_risk,
        risk_score=min(100, url_score),
        flags=flags
    )

def extract_and_analyze_urls(body_text: str, body_html: Optional[str] = None) -> List[URLAnalysis]:
    """
    Extracts all unique URLs from HTML and plain text, analyzing each safely.
    """
    seen_urls: set = set()
    results: List[URLAnalysis] = []

    # 1. Parse HTML anchors first (to preserve anchor_text)
    if body_html:
        try:
            parser = HTMLAnchorExtractor()
            parser.feed(body_html)
            for href, anchor_text in parser.links:
                href = href.strip()
                if href and not href.startswith(("mailto:", "tel:", "javascript:", "#")):
                    norm = href.lower()
                    if norm not in seen_urls:
                        seen_urls.add(norm)
                        results.append(analyze_single_url(href, anchor_text or None))
        except Exception:
            pass

    # 2. Extract plain text regex URLs
    combined_text = body_text or ""
    found_urls = URL_REGEX.findall(combined_text)
    for raw_url in found_urls:
        raw_url = raw_url.strip(".,;:)>\"'")
        norm = raw_url.lower()
        if norm not in seen_urls:
            seen_urls.add(norm)
            results.append(analyze_single_url(raw_url, None))

    return results
