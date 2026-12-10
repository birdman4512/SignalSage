"""Have I Been Pwned provider: email breach lookups (key) and domain breaches (no key)."""

import logging
from urllib.parse import quote

import httpx

from signalsage.ioc.models import IOC, IOCType

from .base import BaseProvider, IntelResult

logger = logging.getLogger(__name__)

_BASE = "https://haveibeenpwned.com/api/v3"
_USER_AGENT = "SignalSage-ThreatIntel/1.0"


class HIBPProvider(BaseProvider):
    name = "HIBP"
    supported_types = [IOCType.EMAIL, IOCType.DOMAIN]
    # Email lookups need a paid key; the domain breach list is public.
    requires_key = False

    def supports(self, ioc_type: IOCType) -> bool:
        if ioc_type == IOCType.EMAIL:
            return bool(self.api_key)
        return ioc_type == IOCType.DOMAIN

    async def lookup(self, ioc: IOC) -> IntelResult | None:
        if ioc.type == IOCType.DOMAIN:
            return await self._lookup_domain(ioc)
        url = f"{_BASE}/breachedaccount/{ioc.value}"
        headers = {
            "hibp-api-key": self.api_key,
            "user-agent": _USER_AGENT,
        }
        try:
            async with self._http() as client:
                resp = await client.get(url, params={"truncateResponse": "false"}, headers=headers)
                if resp.status_code == 404:
                    return IntelResult(
                        provider=self.name,
                        ioc_value=ioc.value,
                        ioc_type=ioc.type,
                        malicious=False,
                        score=0,
                        summary="No breaches found for this email address",
                    )
                if err := self._check_status(resp, ioc):
                    return err
                resp.raise_for_status()
                breaches: list[dict] = resp.json()
        except httpx.TimeoutException:
            return self._error(ioc, "Request timed out")
        except Exception as exc:
            logger.exception("HIBP lookup failed for %s", ioc.value)
            return self._error(ioc, str(exc))

        if not breaches:
            return IntelResult(
                provider=self.name,
                ioc_value=ioc.value,
                ioc_type=ioc.type,
                malicious=False,
                score=0,
                summary="No breaches found",
            )

        total = len(breaches)
        # Sort by breach date descending
        breaches_sorted = sorted(breaches, key=lambda b: b.get("BreachDate", ""), reverse=True)
        recent = breaches_sorted[:5]

        names = [b["Name"] for b in recent]
        extra = total - len(names)

        # Collect data classes across all breaches
        data_classes: set[str] = set()
        for b in breaches:
            for dc in b.get("DataClasses", []):
                data_classes.add(dc)

        sensitive = any(b.get("IsSensitive") for b in breaches)
        verified = sum(1 for b in breaches if b.get("IsVerified"))

        summary = f"Found in {total} breach{'es' if total != 1 else ''}: {', '.join(names)}"
        if extra:
            summary += f" +{extra} more"
        if data_classes:
            dc_list = sorted(data_classes)[:6]
            summary += f". Exposed data: {', '.join(dc_list)}"
        if sensitive:
            summary += ". ⚠️ Includes sensitive breach."

        return IntelResult(
            provider=self.name,
            ioc_value=ioc.value,
            ioc_type=ioc.type,
            malicious=True,
            score=min(100, total * 10),
            summary=summary,
            details={
                "total_breaches": total,
                "verified_breaches": verified,
                "sensitive": sensitive,
                "breaches": [
                    {
                        "name": b["Name"],
                        "date": b.get("BreachDate", ""),
                        "data_classes": b.get("DataClasses", []),
                    }
                    for b in breaches_sorted[:10]
                ],
                "data_classes": sorted(data_classes),
            },
            report_url=f"https://haveibeenpwned.com/account/{ioc.value}",
        )

    async def _lookup_domain(self, ioc: IOC) -> IntelResult | None:
        """Breaches HIBP holds for an organisation's domain.

        A breached organisation is a victim, not a threat, so this never sets a
        verdict; and a domain with no breaches returns nothing, rather than a
        "none found" line on every domain posted in chat.
        """
        try:
            async with self._http() as client:
                resp = await client.get(
                    f"{_BASE}/breaches",
                    params={"domain": ioc.value.lower()},
                    headers={"user-agent": _USER_AGENT},
                )
                if resp.status_code == 404:
                    return None
                if err := self._check_status(resp, ioc):
                    return err
                breaches: list[dict] = resp.json() or []
        except httpx.TimeoutException:
            return self._error(ioc, "Request timed out")
        except Exception as exc:
            logger.exception("HIBP domain lookup failed for %s", ioc.value)
            return self._error(ioc, str(exc))
        if not breaches:
            return None
        breaches.sort(key=lambda b: b.get("BreachDate", ""), reverse=True)
        parts = []
        for b in breaches[:3]:
            count = b.get("PwnCount")
            size = f", {count:,} accounts" if isinstance(count, int) else ""
            parts.append(f"{b.get('Title') or b.get('Name')} ({b.get('BreachDate', '?')}{size})")
        total = len(breaches)
        summary = f"Domain breached {total} time{'s' if total != 1 else ''}: {'; '.join(parts)}"
        if total > 3:
            summary += f" +{total - 3} more"
        return IntelResult(
            provider=self.name,
            ioc_value=ioc.value,
            ioc_type=ioc.type,
            summary=summary,
            details={
                "breaches": [
                    {
                        "name": b.get("Name"),
                        "date": b.get("BreachDate", ""),
                        "accounts": b.get("PwnCount"),
                        "data_classes": b.get("DataClasses", []),
                    }
                    for b in breaches[:10]
                ]
            },
            report_url=f"https://haveibeenpwned.com/Breach/{quote(str(breaches[0].get('Name', '')))}",
        )
