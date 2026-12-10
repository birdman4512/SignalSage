"""Cheap, explainable relevance and conservative story deduplication."""

import hashlib
import json
import re
import time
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


def contains(text: str, phrase: str) -> bool:
    """Whole-word match that also accepts common English inflections.

    "apt" must not match "adaptation", but "llm" should match "LLMs" and
    "exploit" should match "exploited"/"exploitation" — keywords are written
    as base forms, while headlines use whatever form reads naturally.
    Chinese and Japanese phrases match anywhere, since those scripts have no
    word spacing.
    """
    phrase = phrase.strip()
    return bool(
        phrase
        and re.search(
            f"(?<!{_WORD})" + re.escape(phrase) + _INFLECTION + f"(?!{_WORD})", text, re.I
        )
    )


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


def _headline_overlap(x: str, y: str) -> float:
    """Share of meaningful headline words in common (Jaccard)."""

    def words(text: str) -> set[str]:
        return {w for w in re.findall(r"\w+", text.lower()) if len(w) > 2 and w not in _STOPWORDS}

    left, right = words(x), words(y)
    return len(left & right) / len(left | right) if left and right else 0.0


def similar_story(
    a: dict,
    b: dict,
    vec_a: list[float] | None = None,
    vec_b: list[float] | None = None,
) -> bool:
    """Only collapse close headlines AND content, the same CVE with no new development,
    or a near-identical embedding with a largely shared headline."""
    title_a, title_b = str(a.get("title", "")).lower(), str(b.get("title", "")).lower()
    # Different versions of the same URL are updates, not syndication duplicates —
    # except on forum hosts, where a changed post is an edit rather than news
    # (measured: ~8% of Reddit posts change within a day), so re-posting it
    # would just repeat a story already sent.
    link = canonical_url(a.get("link", ""))
    if link == canonical_url(b.get("link", "")):
        host = urlsplit(link).hostname or ""
        if any(host == h or host.endswith("." + h) for h in _EDITS_ARE_NOT_UPDATES):
            return True
        return a.get("version") == b.get("version")
    cves_a = extract_cves(title_a)
    cves_b = extract_cves(title_b)
    if cves_a and cves_b:
        if not cves_a & cves_b:
            return False  # different vulnerabilities, however alike the wording
        ts_a = a.get("published_ts") or a.get("collected")
        ts_b = b.get("published_ts") or b.get("collected")
        recent = ts_a is None or ts_b is None or abs(float(ts_a) - float(ts_b)) <= 48 * 3600
        # "CVE-X disclosed" and "CVE-X now exploited" share a CVE but the second
        # is news; only collapse when neither reports a development the other lacks.
        if recent and _developments(title_a) == _developments(title_b):
            return True
    if set(re.findall(r"\d+", title_a)) != set(re.findall(r"\d+", title_b)):
        return False
    # Embeddings alone over-match (measured on live data: two different Chrome
    # CVEs at 0.95, two unrelated breaches at 0.86), so a near-identical meaning
    # must also share a good part of the headline.
    if (
        vec_a
        and vec_b
        and _cosine(vec_a, vec_b) >= _SAME_STORY_SIMILARITY
        and _headline_overlap(title_a, title_b) >= 0.3
    ):
        return True

    def similarity(x, y):
        left, right = set(re.findall(r"\w+", x.lower())), set(re.findall(r"\w+", y.lower()))
        return len(left & right) / len(left | right) if left and right else 0

    return (
        similarity(title_a, title_b) >= 0.8
        and similarity(a.get("summary", ""), b.get("summary", "")) >= 0.7
    )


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
    text = f"{item.get('title', '')} {item.get('summary', '')}"
    if any(contains(text, term) for term in [*excludes, *profile.get("exclude", [])]):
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
        if contains(text, term):
            in_title = contains(str(item.get("title", "")), term)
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
