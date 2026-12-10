"""Custom regex-based IOC extractor with defanging support."""

import ipaddress
import logging
import re

import tldextract

from .models import IOC, IOCType

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Benign domains to skip
# ---------------------------------------------------------------------------
BENIGN_DOMAINS: set[str] = {
    "google.com",
    "microsoft.com",
    "github.com",
    "youtube.com",
    "facebook.com",
    "twitter.com",
    "amazon.com",
    "cloudflare.com",
    "slack.com",
    "discord.com",
    "example.com",
    "x.com",
    "linkedin.com",
    "apple.com",
    "office.com",
    "windows.com",
    "live.com",
    "outlook.com",
}

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

# Strip code blocks before extraction
_CODE_BLOCK_RE = re.compile(r"```.*?```|`[^`]+`", re.DOTALL)

# IPv4: standard and defanged variants
# Matches: 1.2.3.4, 1.2.3[.]4, 1[.]2[.]3[.]4, 1(.)2(.)3(.)4
_IPV4_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)"
_DOT = r"(?:\[?\.\]?|\(\.\))"
_IPV4_RE = re.compile(
    rf"\b({_IPV4_OCTET}{_DOT}{_IPV4_OCTET}{_DOT}{_IPV4_OCTET}{_DOT}{_IPV4_OCTET})\b"
)

# IPv6 - simplified pattern for full and compressed forms
_IPV6_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
    r"|(?:[0-9a-fA-F]{1,4}:){1,7}:"
    r"|:(?::[0-9a-fA-F]{1,4}){1,7}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"
    r"|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"
    r"|::(?:[fF]{4}(?::0{1,4})?:)?(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,4}:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}"
)

# Hash patterns (128, 64, 40, 32 hex chars). These patterns themselves don't enforce
# the longest-first ordering — that's done by the iteration order in extract() below,
# combined with the _span_used filter so a SHA-256 isn't re-claimed as a SHA-1 prefix.
_SHA512_RE = re.compile(r"\b([0-9a-fA-F]{128})\b")
_SHA256_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")
_SHA1_RE = re.compile(r"\b([0-9a-fA-F]{40})\b")
_MD5_RE = re.compile(r"\b([0-9a-fA-F]{32})\b")

# CVE
_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)

# ASN (Autonomous System Number) — e.g. AS1234, AS 1234
_ASN_RE = re.compile(r"\b(AS\d{1,10})\b", re.IGNORECASE)

# URLs (standard + defanged hxxp/hxxps, also [.] and (.) in domain)
_URL_RE = re.compile(
    r"(?:https?|hxxps?)"  # scheme (including defanged)
    r"(?:://|://)?"  # optional ://
    r"(?:\[?\.\]?|\(\.\)|[^\s<>\"'()[\]{}|\\^`]){3,}",
    re.IGNORECASE,
)

# Email
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")

# Domain (standalone, not part of URL/email)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\[?\.\]?)"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\[?\.\]?)*"
    r"[a-zA-Z]{2,}\b"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _refang(value: str) -> str:
    """Remove common defanging patterns."""
    value = value.replace("[.]", ".").replace("(.)", ".")
    value = value.replace("[", "").replace("]", "")
    value = re.sub(
        r"^hxxps?", lambda m: m.group(0).replace("hxxp", "http"), value, flags=re.IGNORECASE
    )
    return value


def _is_private_ip(ip_str: str) -> bool:
    """Return True if the IP is in a private/reserved range."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_reserved
            or addr.is_multicast
            or addr.is_unspecified
        )
    except ValueError:
        return True


def _root_domain(domain: str) -> str:
    """Return the registered domain (e.g. sub.example.com -> example.com)."""
    ext = tldextract.extract(domain)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return domain


def _is_benign_domain(domain: str) -> bool:
    """Return True if domain (or its root) is on the benign list."""
    root = _root_domain(domain)
    return root in BENIGN_DOMAINS or domain in BENIGN_DOMAINS


# ---------------------------------------------------------------------------
# Main extraction function
# ---------------------------------------------------------------------------


# Slack link markup: <https://x.test/a|label>, <https://x.test>, <mailto:a@x.test|a@x.test>
_CHAT_LINK_RE = re.compile(r"<((?:https?|mailto):[^|>\s]+)(?:\|([^>]*))?>", re.IGNORECASE)


def _unwrap_chat_link(m: re.Match) -> str:
    """What the person typed, rather than Slack's markup around it.

    Slack turns a bare domain into ``<http://example.org|example.org>``: that's
    a domain, not a URL (and the label would otherwise count as a second IOC).
    A link with a path, or one the person wrote with a scheme, stays a URL.
    """
    target, label = m.group(1), (m.group(2) or "").strip()
    if target.lower().startswith("mailto:"):
        return f" {label or target[7:]} "
    bare = re.sub(r"^https?://", "", target, flags=re.IGNORECASE).rstrip("/")
    if label and label.lower() == bare.lower() and "/" not in bare:
        return f" {label} "
    return f" {target} "


def _lower_host(url: str) -> str:
    """Hostnames are case-insensitive: ``http://Example.org/A`` -> ``http://example.org/A``."""
    return re.sub(
        r"^([a-z]+://)?([^/?#]+)",
        lambda m: (m.group(1) or "").lower() + m.group(2).lower(),
        url,
        count=1,
        flags=re.IGNORECASE,
    )


def extract(text: str) -> list[IOC]:
    """Extract IOCs from text, handling defanging and filtering benign values."""
    # Strip code blocks first, then chat link markup
    clean = _CHAT_LINK_RE.sub(_unwrap_chat_link, _CODE_BLOCK_RE.sub(" ", text))

    iocs: list[IOC] = []
    used_spans: list[tuple[int, int]] = []
    seen_values: set[tuple[str, IOCType]] = set()  # deduplicate by (value, type)

    def _span_used(match: re.Match) -> bool:
        start, end = match.span()
        for s, e in used_spans:
            if start < e and end > s:
                return True
        return False

    def _mark(match: re.Match) -> None:
        used_spans.append(match.span())

    def _add(value: str, ioc_type: IOCType, raw: str) -> None:
        key = (value, ioc_type)
        if key not in seen_values:
            seen_values.add(key)
            iocs.append(IOC(value=value, type=ioc_type, raw=raw))

    # --- CVEs (high confidence, extract first) ---
    for m in _CVE_RE.finditer(clean):
        if _span_used(m):
            continue
        _mark(m)
        _add(m.group(1).upper(), IOCType.CVE, m.group(0))

    # --- ASNs ---
    for m in _ASN_RE.finditer(clean):
        if _span_used(m):
            continue
        _mark(m)
        _add(m.group(1).upper(), IOCType.ASN, m.group(0))

    # --- URLs ---
    for m in _URL_RE.finditer(clean):
        if _span_used(m):
            continue
        raw = m.group(0)
        url = _lower_host(_refang(raw).rstrip(".,;)"))
        if len(url) < 10:
            continue
        _mark(m)
        _add(url, IOCType.URL, raw)
        # Also extract domain from URL so domain-level providers (WHOIS, crt.sh,
        # PDNS) run alongside URL-level providers (VT, URLhaus, etc.).
        try:
            ext = tldextract.extract(url)
            if ext.domain and ext.suffix:
                domain = f"{ext.domain}.{ext.suffix}"
                full = (f"{ext.subdomain}.{domain}" if ext.subdomain else domain).lower()
                if not _is_benign_domain(full):
                    _add(full, IOCType.DOMAIN, raw)
        except Exception:
            logger.debug("Failed to extract domain from URL %r", url, exc_info=True)

    # --- Emails ---
    for m in _EMAIL_RE.finditer(clean):
        if _span_used(m):
            continue
        _mark(m)
        _add(m.group(0).lower(), IOCType.EMAIL, m.group(0))

    # --- IPv6 (before IPv4 so embedded IPv4-in-IPv6 like ::ffff:1.2.3.4 is claimed correctly) ---
    for m in _IPV6_RE.finditer(clean):
        if _span_used(m):
            continue
        raw = m.group(0)
        ip = _refang(raw)
        if _is_private_ip(ip):
            continue
        _mark(m)
        _add(ip, IOCType.IPV6, raw)

    # --- IPv4 ---
    for m in _IPV4_RE.finditer(clean):
        if _span_used(m):
            continue
        raw = m.group(0)
        ip = _refang(raw)
        if _is_private_ip(ip):
            continue
        _mark(m)
        _add(ip, IOCType.IPV4, raw)

    # --- Hashes (longest first to avoid partial matches) ---
    for pattern, ioc_type in [
        (_SHA512_RE, IOCType.SHA512),
        (_SHA256_RE, IOCType.SHA256),
        (_SHA1_RE, IOCType.SHA1),
        (_MD5_RE, IOCType.MD5),
    ]:
        for m in pattern.finditer(clean):
            if _span_used(m):
                continue
            _mark(m)
            _add(m.group(1).lower(), ioc_type, m.group(0))

    # --- Standalone domains (not already captured via URL/email) ---
    for m in _DOMAIN_RE.finditer(clean):
        if _span_used(m):
            continue
        raw = m.group(0)
        domain = _refang(raw).lower().rstrip(".")
        # Must have a valid TLD
        ext = tldextract.extract(domain)
        if not ext.domain or not ext.suffix:
            continue
        if _is_benign_domain(domain):
            continue
        _mark(m)
        _add(domain, IOCType.DOMAIN, raw)

    return iocs
