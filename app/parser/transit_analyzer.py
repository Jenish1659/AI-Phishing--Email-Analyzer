import re
import ipaddress
import email.utils
from datetime import datetime, timezone
from typing import List, Optional, Tuple, Dict, Any

from app.engine.models import TransitHop, TransitAnalysis
from app.parser.url_extractor import IPV4_REGEX

IP_IN_RECEIVED_REGEX = re.compile(r'\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]')
FROM_BY_REGEX = re.compile(
    r'(?:from\s+([^\s\(\);]+)(?:\s*\((?:[^\)]*\[(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]|[^\)]*)\))?)?'
    r'(?:\s+by\s+([^\s\(\);]+))?'
    r'(?:\s+with\s+([^\s\(\);]+))?',
    re.IGNORECASE
)

RFC1918_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8")
]

def is_ip_private(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return any(ip_obj in net for net in RFC1918_NETWORKS)
    except Exception:
        return False

def parse_received_timestamp(raw_header: str) -> Tuple[str, Optional[datetime]]:
    """Extracts date string after ';' in Received header."""
    if ";" in raw_header:
        date_str = raw_header.split(";")[-1].strip()
        try:
            parsed_tuple = email.utils.parsedate_to_datetime(date_str)
            if parsed_tuple:
                # normalize to UTC
                if parsed_tuple.tzinfo is None:
                    parsed_tuple = parsed_tuple.replace(tzinfo=timezone.utc)
                else:
                    parsed_tuple = parsed_tuple.astimezone(timezone.utc)
                return date_str, parsed_tuple
        except Exception:
            return date_str, None
    return "", None

def parse_transit_hops(received_headers: List[str]) -> TransitAnalysis:
    """
    Parses a list of Received header strings into an ordered transit hops analysis.
    Received headers are usually ordered newest (top) to oldest (bottom).
    We reverse them so Hop 1 is the originating client / submitting MTA.
    """
    if not received_headers:
        return TransitAnalysis()

    # Oldest first (originating hop)
    ordered_headers = list(reversed(received_headers))
    hops: List[TransitHop] = []
    anomalies: List[str] = []

    prev_dt: Optional[datetime] = None

    for idx, raw_hdr in enumerate(ordered_headers, 1):
        clean_hdr = " ".join(raw_hdr.split()) # flatten newlines & excessive whitespace
        
        # 1. Extract IP
        ip_match = IP_IN_RECEIVED_REGEX.search(clean_hdr)
        ip = ip_match.group(1) if ip_match else ""

        # 2. Extract from / by / with
        from_host = ""
        by_host = ""
        protocol = ""

        from_match = re.search(r'\bfrom\s+([^\s\(\);]+)', clean_hdr, re.IGNORECASE)
        if from_match:
            from_host = from_match.group(1).strip()

        by_match = re.search(r'\bby\s+([^\s\(\);]+)', clean_hdr, re.IGNORECASE)
        if by_match:
            by_host = by_match.group(1).strip()

        with_match = re.search(r'\bwith\s+([^\s\(\);]+)', clean_hdr, re.IGNORECASE)
        if with_match:
            protocol = with_match.group(1).strip()

        # 3. Check TLS
        is_tls = any(kw in clean_hdr.lower() for kw in ("esmtps", "tls", "cipher", "ecdhe", "aes", "starttls"))

        # 4. Extract timestamp
        ts_raw, dt = parse_received_timestamp(clean_hdr)
        delay_seconds = 0
        if prev_dt and dt:
            diff = int((dt - prev_dt).total_seconds())
            delay_seconds = max(0, diff)
            if diff > 7200: # > 2 hours
                anomalies.append(f"Excessive transit delay ({diff // 60} minutes) detected at Hop {idx} ({from_host or ip})")
        if dt:
            prev_dt = dt

        is_priv = is_ip_private(ip) if ip else False

        flags: List[str] = []
        if not is_tls and idx > 1:
            flags.append("Unencrypted In-Transit Transmission (No TLS)")
        if is_priv:
            flags.append("Internal RFC 1918 Private LAN Address")
        if delay_seconds > 300:
            flags.append(f"Transit holding delay: {delay_seconds}s")

        hops.append(TransitHop(
            hop_number=idx,
            from_host=from_host,
            from_ip=ip,
            by_host=by_host,
            protocol=protocol or ("ESMTPS" if is_tls else "SMTP"),
            is_tls=is_tls,
            timestamp_raw=ts_raw,
            timestamp_iso=dt.isoformat() if dt else None,
            delay_seconds=delay_seconds,
            is_private_ip=is_priv,
            flags=flags
        ))

    # Calculate summary metrics
    originating_hop = hops[0] if hops else None
    orig_ip = originating_hop.from_ip if originating_hop else ""
    orig_host = originating_hop.from_host if originating_hop else ""
    orig_is_priv = originating_hop.is_private_ip if originating_hop else False

    total_transit = sum(h.delay_seconds for h in hops)
    all_encrypted = all(h.is_tls for h in hops[1:]) if len(hops) > 1 else (hops[0].is_tls if hops else True)

    if not all_encrypted:
        anomalies.append("One or more intermediate relays transmitted message without TLS encryption")

    return TransitAnalysis(
        total_hops=len(hops),
        originating_ip=orig_ip,
        originating_host=orig_host,
        originating_is_private=orig_is_priv,
        total_transit_seconds=total_transit,
        all_encrypted_tls=all_encrypted,
        hops=hops,
        anomalies=anomalies
    )
