"""Certificate transparency: crt.sh, falling back to SSLMate Cert Spotter.

Both are free and need no key. crt.sh has the fullest index but is often
overloaded: measured from the VM and a home connection, its JSON API answered
the same subdomain query in 1 s, 35 s, or not at all, and returned 502 or 404
(its own query timeout) for a third of requests. So crt.sh gets a short time
limit and Cert Spotter answers when it can't. Cert Spotter allows a few
subdomain queries an hour without a key; an optional free key
(``intel.providers.crtsh.api_key``) raises that.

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
    name = "crt.sh"
    supported_types = [IOCType.DOMAIN]
    requires_key = False  # api_key, when set, is a Cert Spotter key

    async def lookup(self, ioc: IOC) -> IntelResult | None:
        try:
            names, more = await self._crtsh(ioc.value), False
            source = "crt.sh"
        except Exception as exc:
            reason = _reason(exc)
            logger.info("crt.sh unavailable for %s (%s); trying Cert Spotter", ioc.value, reason)
            try:
                names, more = await self._certspotter(ioc.value)
                source = "Cert Spotter"
            except Exception as fallback:
                return self._error(ioc, f"crt.sh {reason}; Cert Spotter {_reason(fallback)}")
        return _result(self.name, ioc, names, source, more)

    async def _crtsh(self, domain: str) -> list[tuple[list[str], str]]:
        params = {"q": f"%.{domain}", "output": "json", "exclude": "expired"}
        async with self._http() as client:
            resp = await client.get(_CRTSH, params=params, timeout=_CRTSH_TIMEOUT)
        if resp.status_code != 200:
            # 404 and 502 are how crt.sh reports its own query timing out.
            raise _Unavailable(f"HTTP {resp.status_code}")
        return [
            (str(e.get("name_value", "")).splitlines(), str(e.get("not_before", "")))
            for e in resp.json()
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
