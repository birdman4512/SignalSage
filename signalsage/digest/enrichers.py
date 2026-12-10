"""Pluggable enrichers and facts summaries for the publish pipeline.

Enrichers add verified facts to a selected story before it's summarised; a
topic picks them with ``enrich: [name, ...]`` (default ``[cves]`` while
``digest.enrich_cves`` is on). Each is ``async (pipeline, article, body) ->
[ {indicator, provider, summary, details, report_url}, ... ]``. The model sees
them as verified enrichment; facts summaries show them directly.

Facts summaries turn a story's structured ``facts`` (set by a source adapter)
into its card text with no model call, keyed by ``facts["kind"]``.

Register with ``@enricher("name")`` and ``@facts_summary("kind")``.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Awaitable, Callable

from signalsage.ioc.models import IOC, IOCType

from .adapters import LEAK_KIND

logger = logging.getLogger(__name__)

Enricher = Callable[..., Awaitable[list[dict]]]
ENRICHERS: dict[str, Enricher] = {}
FACTS_SUMMARIES: dict[str, Callable[[dict], str]] = {}


def enricher(name: str) -> Callable[[Enricher], Enricher]:
    def register(func: Enricher) -> Enricher:
        ENRICHERS[name] = func
        return func

    return register


def facts_summary(kind: str) -> Callable[[Callable[[dict], str]], Callable[[dict], str]]:
    def register(func: Callable[[dict], str]) -> Callable[[dict], str]:
        FACTS_SUMMARIES[kind] = func
        return func

    return register


def _result_entry(indicator: str, result) -> dict:
    return {
        "indicator": indicator,
        "provider": result.provider,
        "summary": result.summary,
        "details": result.details,
        "report_url": result.report_url,
    }


@enricher("cves")
async def enrich_cves(pipeline, article: dict, body: str) -> list[dict]:
    """Up to three CVEs named in the story, looked up with every CVE provider."""
    if not pipeline.processor:
        return []
    out: list[dict] = []
    text = article["title"] + " " + body
    cves = list(dict.fromkeys(re.findall(r"\bCVE-\d{4}-\d{4,}\b", text, re.I)))[:3]
    for cve in cves:
        try:
            results = await pipeline.processor.lookup_ioc(
                IOC(value=cve.upper(), type=IOCType.CVE, raw=cve)
            )
            out.extend(_result_entry(cve.upper(), r) for r in results or [] if not r.error)
        except Exception:
            logger.exception("Article CVE enrichment failed for %s", cve)
    return out


@enricher("hibp_domain")
async def enrich_hibp_domain(pipeline, article: dict, body: str) -> list[dict]:
    """Breaches Have I Been Pwned holds for the story's organisation domain.

    Uses ``facts.domain`` (leak listings carry one when the tracker shows it).
    Calls the HIBP provider alone, not every domain provider.
    """
    domain = str((article.get("facts") or {}).get("domain") or "").lower()
    providers = getattr(pipeline.processor, "providers", None) or []
    hibp = next((p for p in providers if p.name == "HIBP" and p.enabled), None)
    if not domain or hibp is None or not hibp.supports(IOCType.DOMAIN):
        return []
    try:
        result = await hibp.lookup(IOC(value=domain, type=IOCType.DOMAIN, raw=domain))
    except Exception:
        logger.exception("HIBP enrichment failed for %s", domain)
        return []
    return [_result_entry(domain, result)] if result and not result.error else []


def _flag(code: str | None) -> str:
    if not code or not re.fullmatch(r"[A-Z]{2}", code):
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in code) + " "


@facts_summary(LEAK_KIND)
def leak_summary(article: dict) -> str:
    facts = article.get("facts") or {}
    country = facts.get("country")
    where = f"{_flag(country)}{country}" if country else "Country not stated (matched on name)"
    parts = [
        f"Claimed by {facts.get('group') or 'an extortion group'} on its leak site.",
        f"{where}.",
    ]
    if facts.get("domain"):
        parts.append(f"Domain: {facts['domain']}.")
    for item in article.get("enrichment") or []:
        if item.get("provider") == "HIBP" and item.get("summary"):
            parts.append(f"Have I Been Pwned: {item['summary']}.")
    parts.append(
        f"Reported by {facts.get('tracker') or 'a tracker'}. Leak-site claims are unverified."
    )
    return " ".join(parts)


def facts_text(article: dict) -> str:
    """Card text from facts, falling back to the stored summary."""
    kind = str((article.get("facts") or {}).get("kind") or "")
    render = FACTS_SUMMARIES.get(kind)
    return render(article) if render else str(article.get("summary") or article["title"])
