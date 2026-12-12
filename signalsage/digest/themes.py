"""Themes: one developing story that many outlets are covering at once.

A theme pass (``DigestPipeline.publish_themes``) runs for each channel listed
under ``digest.themes.channels``:

1. **Shortlist** (this module, no model calls). Headline terms (words and word
   pairs) are counted in the recent window and in a baseline of the weeks
   before. A term is *bursting* when far more outlets use it now than its
   baseline predicts; stories carrying bursting terms are the shortlist.
   Measured on production (36 h, 1,827 stories, 195 outlets): the shortlist
   held every story of the week's big events and dropped one-off stories.
2. **Grouping** (one model call). The shortlist and the channel's active
   themes go to ``summarizer.group_themes``, which assigns stories to an active
   theme or forms new ones. Python checks every group: a new theme needs
   ``min_stories`` stories from ``min_outlets`` different outlets.
3. **Posting**. A new theme is posted once, with a grounded overview
   (``summarizer.summarize_theme``) and links to the outlets covering it. Later
   coverage is added as a reply in its thread, at most every
   ``update_minutes``, and the parent's counts are updated. Theme stories are
   reserved for the channel, so topic digests don't post them separately.

Outlets are named from the link's host, except for aggregators (Google News,
Bing), whose headlines end in " - Outlet".
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from urllib.parse import urlsplit

# Defaults for digest.themes; config.yaml documents each.
DEFAULTS: dict = {
    "channels": [],
    "window_hours": 36,
    "baseline_days": 14,
    "interval_minutes": 30,
    "min_stories": 4,
    "min_outlets": 3,
    "max_candidates": 180,
    "max_new_per_day": 6,
    "update_minutes": 120,
    "update_summary_min": 4,
    "active_hours": 48,
    "max_links": 8,
}

# A term bursts when (outlets now + 1) / (expected + 2) reaches this, with at
# least MIN_TERM_OUTLETS outlets using it. Measured: real events scored 5-13,
# perennial subjects ("microsoft", "trump") under 2.
BURST_RATIO = 2.5
MIN_TERM_OUTLETS = 3
# Stories filed under one term that can join a shortlist: enough to show the
# model an event, few enough that one huge event can't hide the others.
PER_TERM = 12

_AGGREGATORS = ("news.google.com", "bing.com", "www.bing.com", "msn.com", "www.msn.com")
_OUTLET_SUFFIX = re.compile(r"\s[-–—|]\s([^-–—|]{2,48})$")

_STOP = frozenset(
    """
    a about after against all also amid an and any are as at back be been best big but by
    can could day days did does during each every first for from get gets got had has have
    her his how in into is it its just last latest least live make makes made man may more
    most new news no not now of off on one only or other our out over own people report
    reports said say says should since so some still such than that the their them then
    there these they this those three through to today top two under up update updates us
    via was we week were what when where which while who why will with women would year
    years you your
    """.split()
)


def theme_settings(settings: dict) -> dict:
    """``digest.themes`` over the defaults; ``themes: false`` (or none) has no channels."""
    raw = settings.get("themes")
    if not isinstance(raw, dict):
        return {**DEFAULTS, "channels": []}
    merged = {**DEFAULTS, **raw}
    merged["channels"] = [str(c) for c in merged.get("channels") or [] if c]
    return merged


def aggregated(article: dict) -> bool:
    """True for an aggregator link (Google News, Bing): its page can't be fetched."""
    link = str(article.get("external_url") or article.get("link") or "")
    host = (urlsplit(link).hostname or "").lower()
    return host.removeprefix("www.") in _AGGREGATORS or host.endswith(".google.com")


def outlet(article: dict) -> str:
    """Who published *article*: the host, or for an aggregator link its " - Outlet" suffix."""
    link = str(article.get("external_url") or article.get("link") or "")
    host = (urlsplit(link).hostname or "").lower().removeprefix("www.")
    if aggregated(article):
        match = _OUTLET_SUFFIX.search(str(article.get("title") or ""))
        if match:
            return match.group(1).strip()
    return host or str(article.get("source_name") or "").strip()


def display_title(article: dict) -> str:
    """The headline without an aggregator's " - Outlet" suffix (shown separately)."""
    title = re.sub(r"\s+", " ", str(article.get("title") or "")).strip()
    if aggregated(article):
        match = _OUTLET_SUFFIX.search(title)
        if match:
            title = title[: match.start()].rstrip()
    return title


def headline_terms(title: str) -> frozenset[str]:
    """Distinctive words and adjacent word pairs of a headline, lower case."""
    text = title.lower().replace("’", "'").replace("‘", "'")
    words = [
        w.strip("'.-").removesuffix("'s")
        for w in re.findall(r"[a-z0-9][a-z0-9'.\-]*[a-z0-9]|[a-z0-9]", text)
    ]
    useful = [w if len(w) >= 3 and w not in _STOP and not w.isdigit() else "" for w in words]
    terms = {w for w in useful if w}
    terms.update(f"{a} {b}" for a, b in zip(useful, useful[1:], strict=False) if a and b)
    return frozenset(terms)


def baseline_counts(titles: Iterable[str]) -> Counter:
    """How many baseline headlines use each term."""
    counts: Counter = Counter()
    for title in titles:
        counts.update(headline_terms(title))
    return counts


def bursting_terms(
    stories: list[dict], baseline: Counter, baseline_days: float, window_hours: float
) -> dict[str, float]:
    """{term: burst score} for terms many more outlets use now than the baseline predicts."""
    outlets: dict[str, set[str]] = defaultdict(set)
    for story in stories:
        for term in story["_terms"]:
            outlets[term].add(story["_outlet"])
    scale = (window_hours / 24) / max(baseline_days, 1e-9)
    scores = {}
    for term, names in outlets.items():
        if len(names) < MIN_TERM_OUTLETS:
            continue
        score = (len(names) + 1) / (baseline[term] * scale + 2)
        if score >= BURST_RATIO:
            scores[term] = score
    return scores


def annotate(stories: list[dict]) -> None:
    """Attach ``_outlet`` and ``_terms`` to each story (in place)."""
    for story in stories:
        story["_outlet"] = outlet(story)
        story["_terms"] = headline_terms(display_title(story))


def shortlist(
    stories: list[dict],
    baseline: Counter,
    baseline_days: float,
    window_hours: float,
    limit: int,
    skip: set[str] | frozenset[str] = frozenset(),
) -> tuple[list[dict], dict[str, float]]:
    """Stories carrying bursting terms, at most *limit*, shared fairly between events.

    Each story is filed under its strongest bursting term; the files take
    turns (strongest file first), each giving its strongest story, ranked by
    the sum of its two best term scores, up to ``PER_TERM`` from each. Measured: ranking by strength alone
    filled all 180 places with one event (a wave of attacks covered ~150
    times) and left out every other event that day.
    Terms are scored over all *stories*, but stories whose identity is in
    *skip* (already in a theme) aren't offered: a theme's later coverage still
    bursts alongside the coverage that formed it.
    Returns (stories, term scores). *stories* must be annotated.
    """
    scores = bursting_terms(stories, baseline, baseline_days, window_hours)
    files: dict[str, list[tuple[float, float, dict]]] = defaultdict(list)
    for story in stories:
        if story.get("identity") in skip:
            continue
        hits = sorted(((scores[t], t) for t in story["_terms"] if t in scores), reverse=True)
        if hits:
            strength = sum(score for score, _ in hits[:2])
            files[hits[0][1]].append((strength, float(story.get("collected") or 0), story))
    for entries in files.values():
        entries.sort(key=lambda entry: (entry[0], entry[1]), reverse=True)
    order = sorted(files, key=lambda term: (scores[term], len(files[term])), reverse=True)
    picked: list[dict] = []
    depth = 0
    while len(picked) < limit and depth < PER_TERM and any(len(files[t]) > depth for t in order):
        for term in order:
            if depth < len(files[term]) and len(picked) < limit:
                picked.append(files[term][depth][2])
        depth += 1
    return picked, scores


def coverage(stories: list[dict], limit: int) -> list[dict]:
    """Up to *limit* stories to link, one per outlet first, newest first."""
    ordered = sorted(stories, key=lambda s: float(s.get("collected") or 0), reverse=True)
    picked: list[dict] = []
    seen: set[str] = set()
    for story in ordered:
        name = story.get("_outlet") or outlet(story)
        if name not in seen:
            seen.add(name)
            picked.append(story)
    for story in ordered:
        if story not in picked:
            picked.append(story)
    return picked[:limit]


def link_item(story: dict) -> dict:
    """What a theme post shows for one story; Python-owned, never model output."""
    return {
        "art_id": story["id"],
        "headline": display_title(story)[:160],
        "url": story.get("external_url") or story.get("link") or "",
        "outlet": story.get("_outlet") or outlet(story),
    }


def clean_name(name: object, limit: int = 80) -> str:
    """A model-written theme name as one plain line, or "" when unusable."""
    text = re.sub(r"\s+", " ", str(name or "")).strip().strip("\"'*_#`")
    if not text or re.search(r"https?://|www\.|[<>]", text, re.I):
        return ""
    return text[:limit].rstrip()
