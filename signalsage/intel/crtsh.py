"""Certificate transparency: SSLMate Cert Spotter, falling back to crt.sh.

Both are free. Cert Spotter goes first because it's the reliable one: in
repeated tests it answered every query in 1-10 s, with each certificate listed
once. crt.sh, measured from the VM and a home connection, answered the same
query in 1 s, 35 s or not at all, returned 502 or 404 (its own query timeout)
for a third of requests, and lists each certificate twice (pre-certificate and
final; deduplicated here by serial number). It answers when Cert Spotter can't,
mostly when Cert Spotter's anonymous limit (10 subdomain queries) is used up;
an optional free key (``intel.providers.crtsh.api_key``) lifts that.

Both are asked for current (unexpired) certificates only, which keeps
responses small; domain age comes from the WHOIS provider.
"""

import logging
from datetime import UTC, datetime

import httpx

from signalsage.ioc.models import IOC, IOCType

from .base import BaseProvider, IntelResult

logger = logging.getLogger(__name__)

_CRTSH = "https://crt.sh/"
_CERTSPOTTER = "https://api.certspotter.com/v1/issuances"
# crt.sh answers within a few seconds or not at all; waiting longer only
# delays every domain report, since a report waits for all providers.
_CRTSH_TIMEOUT = 8.0


class CRTShProvider(BaseProvider):
    name = "Cert Transparency"
    supported_types = [IOCType.DOMAIN]
    requires_key = False  # api_key, when set, is a Cert Spotter key

    async def lookup(self, ioc: IOC) -> IntelResult | None:
        try:
            names, more = await self._certspotter(ioc.value)
            source = "Cert Spotter"
        except Exception as exc:
            reason = _reason(exc)
            logger.info("Cert Spotter unavailable for %s (%s); trying crt.sh", ioc.value, reason)
            try:
                names, more = await self._crtsh(ioc.value), False
                source = "crt.sh"
            except Exception as fallback:
                return self._error(ioc, f"Cert Spotter {reason}; crt.sh {_reason(fallback)}")
        return _result(self.name, ioc, names, source, more)

    async def _crtsh(self, domain: str) -> list[tuple[list[str], str]]:
        params = {"q": f"%.{domain}", "output": "json", "exclude": "expired"}
        async with self._http() as client:
            resp = await client.get(_CRTSH, params=params, timeout=_CRTSH_TIMEOUT)
        if resp.status_code != 200:
            # 404 and 502 are how crt.sh reports its own query timing out.
            raise _Unavailable(f"HTTP {resp.status_code}")
        # One entry per log record: a pre-certificate and its final certificate
        # share a serial number, so keep one of each.
        unique: dict[str, dict] = {}
        for entry in resp.json():
            serial = str(entry.get("serial_number") or entry.get("id"))
            unique.setdefault(serial, entry)
        return [
            (str(e.get("name_value", "")).splitlines(), str(e.get("not_before", "")))
            for e in unique.values()
        ]

    async def _certspotter(self, domain: str) -> tuple[list[tuple[list[str], str]], bool]:
        """One page of current issuances, and whether more pages follow."""
        params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else None
        async with self._http() as client:
            resp = await client.get(
                _CERTSPOTTER, params=params, headers=headers, timeout=self.timeout
            )
        if resp.status_code == 429:
            raise _Unavailable("rate limited (an API key raises the limit)")
        if resp.status_code != 200:
            raise _Unavailable(f"HTTP {resp.status_code}")
        certs = [
            ([str(n) for n in e.get("dns_names") or []], str(e.get("not_before", "")))
            for e in resp.json()
        ]
        return certs, 'rel="next"' in resp.headers.get("link", "")


class _Unavailable(Exception):
    pass


def _reason(exc: Exception) -> str:
    if isinstance(exc, httpx.TimeoutException):
        return "timed out"
    if isinstance(exc, _Unavailable):
        return str(exc)
    return type(exc).__name__


def _result(
    provider: str,
    ioc: IOC,
    certs: list[tuple[list[str], str]],
    source: str,
    more: bool = False,
) -> IntelResult:
    domain = ioc.value
    report_url = f"https://crt.sh/?q=%.{domain}"
    if not certs:
        return IntelResult(
            provider=provider,
            ioc_value=domain,
            ioc_type=ioc.type,
            malicious=None,
            summary=f"No current certificates in transparency logs (via {source})",
            report_url=report_url,
        )
    names: set[str] = set()
    has_wildcard = False
    earliest: datetime | None = None
    for cert_names, not_before in certs:
        for raw in cert_names:
            name = raw.strip().lower()
            if name == f"*.{domain}":
                has_wildcard = True
            name = name.removeprefix("*.")
            if name:
                names.add(name)
        try:
            issued = datetime.fromisoformat(not_before.replace("Z", "+00:00"))
        except ValueError:
            continue
        if issued.tzinfo is None:
            issued = issued.replace(tzinfo=UTC)
        if earliest is None or issued < earliest:
            earliest = issued

    subdomains = sorted(n for n in names if n != domain)
    plus = "+" if more else ""
    parts = [f"{len(certs)}{plus} current certs, {len(names)}{plus} unique names. "]
    if earliest:
        parts.append(f"Oldest issued {(datetime.now(UTC) - earliest).days} days ago. ")
    if has_wildcard:
        parts.append("⚠️ Wildcard cert found. ")
    if subdomains:
        shown = subdomains[:8]
        extra = len(subdomains) - len(shown)
        parts.append("Subdomains: " + ", ".join(shown) + (f" +{extra} more" if extra else ""))
    parts.append(f" (via {source})")
    return IntelResult(
        provider=provider,
        ioc_value=domain,
        ioc_type=ioc.type,
        malicious=None,
        summary="".join(parts).strip(),
        details={
            "source": source,
            "total_certs": len(certs),
            "unique_names": len(names),
            "subdomains": subdomains[:20],
            "has_wildcard": has_wildcard,
            "first_seen": earliest.isoformat() if earliest else None,
        },
        report_url=report_url,
    )
