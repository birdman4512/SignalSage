"""Source adapters: parse a source's raw response into story records.

A source with ``kind: <name>`` is parsed by the adapter registered under that
name instead of the generic RSS / JSON / page handling. An adapter receives the
raw text and the source config and returns story records in the usual shape
(``title``, ``link``, ``summary``, ``published_ts``, ``guid``), optionally with:

- ``facts``: structured fields (e.g. ``{"country": "AU"}``) that topic
  ``filter:`` criteria, routing ``share_when:`` and the ``facts`` summary mode
  read. A story with facts is never fetched as a web page, and by default is
  summarised from its facts instead of by the model.
- ``identity_key``: the story's identity, when one story can appear at several
  URLs (the same victim listed by several trackers).

Register an adapter with ``@adapter("name")``.
"""

from __future__ import annotations

import calendar
import html
import json
import re
import time
import unicodedata
from collections.abc import Callable
from datetime import UTC, datetime
from urllib.parse import quote

import feedparser

Adapter = Callable[[str, dict], list[dict]]
ADAPTERS: dict[str, Adapter] = {}


def adapter(name: str) -> Callable[[Adapter], Adapter]:
    def register(func: Adapter) -> Adapter:
        ADAPTERS[name] = func
        return func

    return register


# ---------------------------------------------------------------------- #
# Ransomware leak-site trackers                                          #
# ---------------------------------------------------------------------- #
# Each tracker republishes the victims extortion groups post on their leak
# sites, and says where a victim is from in its own way: ransomware.live gives
# an ISO code in <category>; RansomFeed's description says "The target comes
# from <b>Australia</b>"; RansomLook says nothing. Leak-site descriptions can
# quote stolen personal data, so records keep only the victim, group, country,
# domain, time and a link to the tracker: never the description.

LEAK_KIND = "leak_listing"

# Country names as RansomFeed spells them. Unknown names leave the country
# unset, so a topic's hint patterns still apply.
COUNTRY_CODES = {
    "argentina": "AR",
    "australia": "AU",
    "austria": "AT",
    "belgium": "BE",
    "brazil": "BR",
    "canada": "CA",
    "chile": "CL",
    "china": "CN",
    "colombia": "CO",
    "czech republic": "CZ",
    "czechia": "CZ",
    "denmark": "DK",
    "egypt": "EG",
    "finland": "FI",
    "france": "FR",
    "germany": "DE",
    "greece": "GR",
    "hong kong": "HK",
    "india": "IN",
    "indonesia": "ID",
    "ireland": "IE",
    "israel": "IL",
    "italy": "IT",
    "japan": "JP",
    "malaysia": "MY",
    "mexico": "MX",
    "netherlands": "NL",
    "new zealand": "NZ",
    "nigeria": "NG",
    "norway": "NO",
    "peru": "PE",
    "philippines": "PH",
    "poland": "PL",
    "portugal": "PT",
    "romania": "RO",
    "saudi arabia": "SA",
    "singapore": "SG",
    "south africa": "ZA",
    "south korea": "KR",
    "spain": "ES",
    "sweden": "SE",
    "switzerland": "CH",
    "taiwan": "TW",
    "thailand": "TH",
    "turkey": "TR",
    "türkiye": "TR",
    "united arab emirates": "AE",
    "united kingdom": "GB",
    "uk": "GB",
    "united states": "US",
    "usa": "US",
    "vietnam": "VN",
}

_RL_TITLE = re.compile(
    r"^\W*(?P<group>.+?)\s+has just published a new victim\s*:\s*(?P<victim>.+)$"
)
_RF_COUNTRY = re.compile(r"comes from\s*(?:<b>)?\s*([^<.]+?)\s*(?:</b>|\.|$)", re.I)
_TAG = re.compile(r"<[^>]+>")
_DOMAIN = re.compile(r"(?<![@\w.-])((?:[a-z0-9-]+\.)+[a-z]{2,})(?![\w-])", re.I)
# Words that differ between trackers' spellings of one victim's name.
_NOISE = re.compile(
    r"\b(?:the|pty|ltd|limited|inc|incorporated|llc|plc|gmbh|co|corp|corporation|company"
    r"|group|holdings|australia|australian)\b"
)


def _text(value: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(_TAG.sub(" ", value or ""))).strip()


def victim_key(name: str) -> str:
    """Loose identity for one victim across trackers: "Repco Pty Ltd" == "REPCO"."""
    text = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower().strip()
    if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", text):
        text = text.split(".")[0]  # a bare domain keys on its first label
    text = _NOISE.sub(" ", text.replace("&", " "))
    return re.sub(r"[^a-z0-9]+", "", text) or re.sub(r"\s+", "", name.lower())


def _domain(*texts: str) -> str:
    for text in texts:
        found = _DOMAIN.search((text or "").replace("[.]", "."))
        if found:
            return found.group(1).lower()
    return ""


def leak_record(
    *,
    tracker: str,
    victim: str,
    group: str,
    country: str | None,
    published: float,
    link: str,
    guid: str,
    domain: str = "",
) -> dict:
    victim = _text(victim)[:200]
    group = _text(group)[:100] or "unknown group"
    where = f" ({country})" if country else ""
    return {
        "title": f"{victim} listed by {group}",
        "link": link,
        "summary": f"{group} listed {victim}{where} on its leak site, as reported by {tracker}.",
        "published_ts": published,
        "guid": guid,
        "identity_key": f"leak:{victim_key(victim)}",
        "facts": {
            "kind": LEAK_KIND,
            "victim": victim,
            "group": group,
            "country": country,
            "domain": domain or _domain(victim),
            "tracker": tracker,
        },
    }


def _entry_time(entry) -> float | None:
    parsed = entry.get("published_parsed") or entry.get("updated_parsed")
    return float(calendar.timegm(parsed)) if parsed else None


def _first_tag(entry) -> str:
    tags = entry.get("tags") or []
    return str(tags[0].get("term") or "").strip() if tags else ""


@adapter("ransomware_live")
def parse_ransomware_live(raw: str, source: dict) -> list[dict]:
    """https://www.ransomware.live/rss.xml: ISO country code in <category>."""
    out = []
    for entry in feedparser.parse(raw).entries:
        match = _RL_TITLE.match(_text(entry.get("title", "")))
        if not match:
            continue
        code = _first_tag(entry).upper()
        country = code if re.fullmatch(r"[A-Z]{2}", code) else None
        out.append(
            leak_record(
                tracker="ransomware.live",
                victim=match.group("victim"),
                group=match.group("group"),
                country=country,
                published=_entry_time(entry) or time.time(),
                link=str(entry.get("link") or ""),
                guid=str(entry.get("id") or entry.get("link") or match.group(0)),
                # The description is read for a domain only, and only when
                # there's no country; nothing else of it is kept.
                domain="" if country else _domain(_text(entry.get("summary", ""))[:120]),
            )
        )
    return out


@adapter("ransomfeed")
def parse_ransomfeed(raw: str, source: dict) -> list[dict]:
    """https://ransomfeed.it/rss-complete.php: group in <category>, country in prose."""
    # The HTTP header says iso-8859-1 but the body is UTF-8, so the shared
    # fetcher's decode leaves "TarumÃ£" for "Tarumã": undo it when it round-trips.
    try:
        raw = raw.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        pass
    out = []
    for entry in feedparser.parse(raw).entries:
        victim = _text(entry.get("title", ""))
        if not victim:
            continue
        found = _RF_COUNTRY.search(entry.get("summary", "") or "")
        name = _text(found.group(1)).lower() if found else ""
        out.append(
            leak_record(
                tracker="RansomFeed",
                victim=victim,
                group=_first_tag(entry),
                country=COUNTRY_CODES.get(name),
                published=_entry_time(entry) or time.time(),
                link=str(entry.get("link") or ""),
                guid=str(entry.get("id") or entry.get("link") or victim),
            )
        )
    return out


@adapter("ransomlook")
def parse_ransomlook(raw: str, source: dict) -> list[dict]:
    """https://www.ransomlook.io/api/recent: JSON, no country."""
    out = []
    for item in json.loads(raw):
        victim = _text(str(item.get("post_title") or ""))
        group = str(item.get("group_name") or "").strip()
        if not victim or not group:
            continue
        try:
            published = (
                datetime.fromisoformat(str(item["discovered"])).replace(tzinfo=UTC).timestamp()
            )
        except (KeyError, ValueError):
            published = time.time()
        out.append(
            leak_record(
                tracker="RansomLook",
                victim=victim,
                group=group,
                country=None,
                published=published,
                link=f"https://www.ransomlook.io/group/{quote(group)}",
                guid=f"{group}:{victim}",
                # Descriptions often open with the victim's domain.
                domain=_domain(victim, _text(str(item.get("description") or ""))[:80]),
            )
        )
    return out
