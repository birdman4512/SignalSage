"""Story routing: send a story from any source to the topics it belongs to.

Every source's stories are offered to every *routed* topic (one with a
``description``). A cheap keyword pass decides the clear cases. Embeddings
then compare each remaining story with each topic's description: close matches
route, clear misses stop there, and only the uncertain middle goes to the model
in large batches, which picks topics from a fixed list. Python owns the topic
names, so a reply can only choose among them, never a channel.
"""

import math
import time
from collections import deque

from .ranking import contains

AI_MODES = ("off", "shadow", "on")

# Collection checkpoint name for sources that belong to no topic of their own.
SHARED_TOPIC = "_shared"

DEFAULTS = {
    "enabled": True,
    "keywords": "shadow",
    "ai": "shadow",
    "interval_minutes": 60,
    "max_topics_per_story": 1,
    "max_ai_calls_per_day": 24,
    "ai_batch_size": 40,
    "max_age_hours": 24,
    "embeddings": "shadow",
    "similarity_route": 0.80,
    "similarity_skip": 0.65,
    "embed_batch_size": 50,
    "max_embed_per_pass": 200,
    "max_embed_stories_per_day": 900,
}

EMBED_DIMENSIONS = 256


def routing_settings(settings: dict | None) -> dict:
    """``digest.routing`` merged over the defaults."""
    raw = (settings or {}).get("routing")
    if raw is False:
        return {**DEFAULTS, "enabled": False}
    return {**DEFAULTS, **(raw if isinstance(raw, dict) else {})}


def routed_topics(topics: list[dict]) -> list[dict]:
    """Topics that accept stories from any source: those with a description."""
    return [
        t for t in topics if str(t.get("description") or "").strip() and not t.get("watch_mode")
    ]


def keyword_score(article: dict, keywords: list[str]) -> float:
    """3 per keyword in the headline, 1.5 per keyword only in the excerpt."""
    title = str(article.get("title", ""))
    text = f"{title} {article.get('summary', '')}"
    score = 0.0
    for term in keywords:
        if contains(title, term):
            score += 3.0
        elif contains(text, term):
            score += 1.5
    return score


def vetoed(article: dict, excludes: list[str]) -> bool:
    text = f"{article.get('title', '')} {article.get('summary', '')}"
    return any(contains(text, term) for term in excludes)


def unit(vector: list[float]) -> list[float]:
    """*vector* scaled to length 1 (reduced-size embeddings aren't normalised)."""
    norm = math.sqrt(sum(x * x for x in vector))
    return [x / norm for x in vector] if norm else vector


def similarity(a: list[float], b: list[float]) -> float:
    """Cosine similarity of two unit vectors."""
    return sum(x * y for x, y in zip(a, b, strict=False))


def embedding_text(article: dict) -> str:
    return f"{article.get('title', '')}\n{str(article.get('summary', ''))[:300]}"


def embedding_decision(
    sims: dict[str, float], slots: int, route_at: float, skip_below: float
) -> tuple[list[tuple[str, float]], list[str]]:
    """(topics to route, topics still uncertain) from per-topic similarities.

    At or above *route_at* routes (best first, at most *slots*); below
    *skip_below* rules a topic out; anything between is left for the model.
    """
    ranked = sorted(sims.items(), key=lambda item: item[1], reverse=True)
    routed = [(name, sim) for name, sim in ranked if sim >= route_at][:slots]
    uncertain = [name for name, sim in ranked if skip_below <= sim < route_at]
    return routed, uncertain


class CallBudget:
    """Rolling 24-hour cap on model requests (in memory; resets on restart)."""

    def __init__(self, per_day: int):
        self.per_day = max(0, int(per_day))
        self._calls: deque[float] = deque()

    def _trim(self, now: float) -> None:
        while self._calls and self._calls[0] < now - 86400:
            self._calls.popleft()

    def available(self) -> int:
        self._trim(time.time())
        return max(0, self.per_day - len(self._calls))

    def used(self) -> int:
        self._trim(time.time())
        return len(self._calls)

    def spend(self, count: int = 1) -> None:
        now = time.time()
        self._calls.extend([now] * max(1, count))
