"""Cheap, explainable relevance and conservative story deduplication."""

import functools
import hashlib
import json
import re
import time
from typing import NamedTuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_TRACKING_PARAMS = frozenset(
    {"fbclid", "gclid", "mc_cid", "mc_eid", "yclid", "msclkid", "_hsenc", "_hsmi"}
)
_REDDIT_SUB_RE = re.compile(r"^/r/([A-Za-z0-9_]+)")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)


def canonical_url(value: str) -> str:
    try:
        url = urlsplit(value.strip())
        if url.scheme not in ("http", "https") or not url.hostname or url.username:
            return ""
        if any(c in value for c in "<>\"'|`{}\\^"):
            return ""
        query = [
            (k, v)
            for k, v in parse_qsl(url.query, keep_blank_values=True)
            if not k.lower().startswith("utm_") and k.lower() not in _TRACKING_PARAMS
        ]
        return urlunsplit(
            (url.scheme.lower(), url.netloc.lower(), url.path or "/", urlencode(sorted(query)), "")
        )
    except ValueError:
        return ""


def source_feedback_key(url: str) -> str:
    """Granular feedback key: subreddit for Reddit URLs, lowercase host otherwise."""
    try:
        parsed = urlsplit(str(url or ""))
    except ValueError:
        return ""
    host = (parsed.hostname or "").lower()
    if host == "reddit.com" or host.endswith(".reddit.com"):
        match = _REDDIT_SUB_RE.match(parsed.path or "")
        if match:
            return f"reddit.com/r/{match.group(1).lower()}"
    return host


def extract_cves(text: str) -> set[str]:
    """Return uppercased CVE IDs mentioned in *text*."""
    return {m.upper() for m in _CVE_RE.findall(str(text or ""))}


def _cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b, strict=False))


# Calibrated on live story embeddings (gemini-embedding-001, 256 dims): any two
# stories score p50 0.77, p90 0.81, p99 0.88, so only similarity well above
# that means "the same kind of story".
_LIKE_FROM, _LIKE_FULL = 0.84, 0.92
_DISLIKE_FROM, _DISLIKE_FULL = 0.85, 0.93
_MAX_SEMANTIC = 1.5
# A story with no keyword match is nominated only on a bonus this strong.
SEMANTIC_NOMINATE = 1.2


def semantic_feedback_bonus(
    vector: list[float] | None,
    liked: list[list[float]],
    disliked: list[list[float]],
) -> tuple[float, str | None]:
    """Score adjustment in [-1.5, +1.5] from similarity to voted story embeddings."""
    if not vector or (not liked and not disliked):
        return 0.0, None

    def closeness(votes: list[list[float]]) -> float:
        sims = sorted((_cosine(vector, v) for v in votes), reverse=True)
        return sum(sims[:3]) / 3 if len(sims) >= 3 else sims[0]

    def ramp(sim: float, start: float, full: float) -> float:
        return max(0.0, min(_MAX_SEMANTIC, (sim - start) / (full - start) * _MAX_SEMANTIC))

    pos = ramp(closeness(liked), _LIKE_FROM, _LIKE_FULL) if liked else 0.0
    neg = ramp(closeness(disliked), _DISLIKE_FROM, _DISLIKE_FULL) if disliked else 0.0
    delta = round(max(-_MAX_SEMANTIC, min(_MAX_SEMANTIC, pos - neg)), 3)
    if abs(delta) < 0.15:
        return 0.0, None
    label = (
        f"Similar to liked stories ({delta:+.1f})"
        if delta > 0
        else f"Similar to disliked stories ({delta:+.1f})"
    )
    return delta, label


_INFLECTION = r"(?:s|es|ed|d|ing|er|ers|ation|ations)?"
# A word character that is not Chinese or Japanese. Those scripts don't put
# spaces between words, so a neighbouring CJK character is not a "word" for
# boundary purposes: 零日 matches inside 零日漏洞, and "0day" inside "0day漏洞".
_WORD = r"[^\W\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]"


def contains(text: str, phrase: str, folded: str | None = None) -> bool:
    """Whole-word match that also accepts common English inflections.

    "apt" must not match "adaptation", but "llm" should match "LLMs" and
    "exploit" should match "exploited"/"exploitation" — keywords are written
    as base forms, while headlines use whatever form reads naturally.
    Chinese and Japanese phrases match anywhere, since those scripts have no
    word spacing. *folded* is ``text.casefold()``, for a caller checking many
    phrases against one text.
    """
    phrase = phrase.strip()
    # A plain substring test first: the boundary lookbehind makes the regex try
    # every position, and most phrases aren't in the text at all.
    if not phrase or phrase.casefold() not in (text.casefold() if folded is None else folded):
        return False
    pattern = _phrases_pattern((phrase,))
    return bool(pattern and pattern.search(text))


def contains_any(text: str, phrases) -> bool:
    """True when *text* contains any of *phrases*, by the rules of :func:`contains`.

    One combined search instead of one per phrase: the urgent pass checks every
    topic's candidates against its alert terms (~45,000 checks), which held the
    event loop for minutes on the e2-micro.
    """
    folded = text.casefold()
    present = {p.strip() for p in phrases if p and p.strip() and p.strip().casefold() in folded}
    pattern = _phrases_pattern(tuple(sorted(present)))
    return bool(pattern and pattern.search(text))


@functools.lru_cache(maxsize=4096)
def _phrases_pattern(phrases: tuple[str, ...]) -> re.Pattern | None:
    """Compiled once: the CJK-aware boundaries make each pattern costly to build."""
    phrases = tuple(p for p in phrases if p)
    if not phrases:
        return None
    # Longest first, so a phrase isn't cut short by a shorter one it starts with.
    body = "|".join(re.escape(p) for p in sorted(phrases, key=len, reverse=True))
    return re.compile(f"(?<!{_WORD})(?:{body}){_INFLECTION}(?!{_WORD})", re.I)


def fingerprint(value) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()


def article_identity(item: dict) -> tuple[str, str]:
    """Identity is stable; content revisions get a separate version."""
    url = canonical_url(str(item.get("link") or ""))
    # A source adapter can name the story itself (e.g. "leak:repco"), so several
    # trackers' listings of one victim are versions of one story, not three.
    identity = (
        str(item.get("identity_key") or "")
        or url
        or f"{item.get('source_url', '')}:{item.get('guid') or item.get('title', '')}"
    )
    content = re.sub(r"\s+", " ", f"{item.get('title', '')} {item.get('summary', '')}").strip()
    return fingerprint(identity), fingerprint(content)


_EDITS_ARE_NOT_UPDATES = ("reddit.com", "lobste.rs")


_SAME_STORY_SIMILARITY = 0.88
# What a vulnerability story reports, by category: two stories about one CVE
# are the same news only if they report the same kinds of development.
_DEVELOPMENTS = {
    "exploited": re.compile(
        r"\b(?:exploit(?:s|ed|ation|ing)?|in the wild|zero-day|0-day|kev)\b", re.I
    ),
    "patched": re.compile(r"\b(?:patch(?:ed|es)?|fix(?:ed|es)?|update[sd]?|out-of-band)\b", re.I),
    "poc": re.compile(r"\b(?:proof[- ]of[- ]concept|poc|exploit code)\b", re.I),
    "ransomware": re.compile(r"\bransomware\b", re.I),
    "emergency": re.compile(r"\b(?:emergency|urgent|critical alert)\b", re.I),
}
_STOPWORDS = frozenset(
    "the and for with from that this into over after about what why how are was "
    "were has have had its their says said new more than you your".split()
)


def _developments(title: str) -> set[str]:
    return {name for name, pattern in _DEVELOPMENTS.items() if pattern.search(title)}


def _headline_words(text: str) -> frozenset[str]:
    return frozenset(
        w for w in re.findall(r"\w+", text.lower()) if len(w) > 2 and w not in _STOPWORDS
    )


def _jaccard(left: frozenset[str], right: frozenset[str]) -> float:
    return len(left & right) / len(left | right) if left and right else 0.0


def _headline_overlap(x: str, y: str) -> float:
    """Share of meaningful headline words in common (Jaccard)."""
    return _jaccard(_headline_words(x), _headline_words(y))


class _StoryKey(NamedTuple):
    link: str
    edits_not_updates: bool
    title: str
    cves: frozenset[str]
    developments: frozenset[str]
    numbers: frozenset[str]
    headline: frozenset[str]
    title_words: frozenset[str]
    summary: str  # its words are only needed for near-identical headlines


@functools.lru_cache(maxsize=32768)
def _story_key(link: str, title: str, summary: str) -> _StoryKey:
    """What ``similar_story`` compares, worked out once per story.

    A publish run compares every candidate with every recent delivery and every
    other candidate: millions of calls for a 1,400-story topic, which took
    7-15 minutes on the e2-micro while recomputing these for both sides each time.
    """
    canonical = canonical_url(link)
    host = urlsplit(canonical).hostname or ""
    title = title.lower()
    return _StoryKey(
        link=canonical,
        edits_not_updates=any(host == h or host.endswith("." + h) for h in _EDITS_ARE_NOT_UPDATES),
        title=title,
        cves=frozenset(extract_cves(title)),
        developments=frozenset(_developments(title)),
        numbers=frozenset(re.findall(r"\d+", title)),
        headline=_headline_words(title),
        title_words=frozenset(re.findall(r"\w+", title)),
        summary=summary,
    )


@functools.lru_cache(maxsize=1024)
def _summary_words(summary: str) -> frozenset[str]:
    return frozenset(re.findall(r"\w+", summary.lower()))


def _key(item: dict) -> _StoryKey:
    return _story_key(
        str(item.get("link") or ""), str(item.get("title") or ""), str(item.get("summary") or "")
    )


def similar_story(
    a: dict,
    b: dict,
    vec_a: list[float] | None = None,
    vec_b: list[float] | None = None,
) -> bool:
    """Only collapse close headlines AND content, the same CVE with no new development,
    or a near-identical embedding with a largely shared headline."""
    key_a, key_b = _key(a), _key(b)
    # Different versions of the same URL are updates, not syndication duplicates —
    # except on forum hosts, where a changed post is an edit rather than news
    # (measured: ~8% of Reddit posts change within a day), so re-posting it
    # would just repeat a story already sent.
    if key_a.link == key_b.link:
        if key_a.edits_not_updates:
            return True
        return a.get("version") == b.get("version")
    if key_a.cves and key_b.cves:
        if not key_a.cves & key_b.cves:
            return False  # different vulnerabilities, however alike the wording
        ts_a = a.get("published_ts") or a.get("collected")
        ts_b = b.get("published_ts") or b.get("collected")
        recent = ts_a is None or ts_b is None or abs(float(ts_a) - float(ts_b)) <= 48 * 3600
        # "CVE-X disclosed" and "CVE-X now exploited" share a CVE but the second
        # is news; only collapse when neither reports a development the other lacks.
        if recent and key_a.developments == key_b.developments:
            return True
    if key_a.numbers != key_b.numbers:
        return False
    # Embeddings alone over-match (measured on live data: two different Chrome
    # CVEs at 0.95, two unrelated breaches at 0.86), so a near-identical meaning
    # must also share a good part of the headline.
    if (
        vec_a
        and vec_b
        and _jaccard(key_a.headline, key_b.headline) >= 0.3
        and _cosine(vec_a, vec_b) >= _SAME_STORY_SIMILARITY
    ):
        return True
    return (
        _jaccard(key_a.title_words, key_b.title_words) >= 0.8
        and _jaccard(_summary_words(key_a.summary), _summary_words(key_b.summary)) >= 0.7
    )


_MAGNITUDES = {
    "thousand": 1e3, "k": 1e3,
    "million": 1e6, "mil": 1e6, "mn": 1e6, "m": 1e6,
    "billion": 1e9, "bn": 1e9, "b": 1e9,
}  # fmt: skip
# "1.2 million customers", "5m users", "273,905,108 breached accounts": a count
# of people or records, with at most two words before the noun. Money ("$5
# million") and years don't count: the number must be followed by such a noun.
_AFFECTED_RE = re.compile(
    r"(?<![\w$£€.,])(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)\s*"
    r"(thousand|million|billion|mil|mn|bn|k|m|b)?\b"
    r"(?:\s+[a-z][\w'-]*){0,2}?\s+"
    r"(?:customers?|users?|accounts?|records?|patients?|members?|clients?|individuals?"
    r"|people|persons|australians?|subscribers?|students?|employees?|citizens?"
    r"|residents?|voters?|e-?mail addresses|addresses|identities|passwords|profiles)\b",
    re.I,
)


def affected_count(text: str) -> int:
    """The largest count of affected people or records *text* states, else 0."""
    best = 0.0
    for number, magnitude in _AFFECTED_RE.findall(text or ""):
        value = float(number.replace(",", "")) * _MAGNITUDES.get(magnitude.lower(), 1)
        best = max(best, value)
    return int(best)


def score_article(
    item: dict,
    profile: dict,
    keywords: list[str],
    excludes: list[str],
    feedback: dict[str, float] | None = None,
    open_topic: bool = False,
    semantic_bonus: float = 0.0,
    semantic_reason: str | None = None,
) -> tuple[float, list[str], bool]:
    title = str(item.get("title", ""))
    text = f"{item.get('title', '')} {item.get('summary', '')}"
    folded, folded_title = text.casefold(), title.casefold()
    if any(contains(text, term, folded) for term in [*excludes, *profile.get("exclude", [])]):
        return -100, ["Excluded subject"], True
    score = 0.0
    reasons = []
    if open_topic:
        # A topic without its own keywords takes every story from its sources;
        # the shared profile only ranks them, it must not empty the topic.
        score = 3.0
        reasons.append("Selected topic source")
    weights = dict(profile.get("topics") or {})
    for term in keywords:
        weights[term] = max(float(weights.get(term, 0)), 3.0)
    for term in profile.get("products", []):
        weights[term] = max(float(weights.get(term, 0)), 4.0)
    for term in profile.get("geography", []):
        weights[term] = max(float(weights.get(term, 0)), 2.0)
    for term, weight in weights.items():
        if contains(text, term, folded):
            in_title = contains(title, term, folded_title)
            score += float(weight) * (1 if in_title else 0.5)
            reasons.append(f"{'Matches' if in_title else 'Mentions'} {term}")
    if not weights and not open_topic:
        score = 3.0
        reasons.append("Selected topic source")
    # Strong semantic match to liked stories can nominate a story even without a literal keyword hit.
    if score == 0 and semantic_bonus >= SEMANTIC_NOMINATE:
        score = semantic_bonus
        if semantic_reason:
            reasons.append(semantic_reason)
    # Source trust cannot make an unrelated story relevant on its own.
    elif score > 0 and semantic_bonus:
        score += semantic_bonus
        if semantic_reason:
            reasons.append(semantic_reason)
    if score > 0:
        target_url = item.get("link") or item.get("source_url", "")
        host = urlsplit(target_url).hostname or ""
        fb_key = source_feedback_key(target_url)
        score += float((profile.get("sources") or {}).get(host, 0))
        fb_delta = (feedback or {}).get(fb_key)
        if fb_delta is None and fb_key != host:
            fb_delta = (feedback or {}).get(host, 0)
        score += max(-2, min(2, fb_delta or 0))
        published = item.get("published_ts")
        if published:
            age = max(0, time.time() - published)
            score += max(0, 0.5 * (1 - age / (7 * 86400)))
    return score, reasons, False
