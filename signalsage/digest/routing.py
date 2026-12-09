"""Story routing: send a story from any source to the topics it belongs to.

Every source's stories are offered to every *routed* topic (one with a
``description``). A cheap keyword pass decides the clear cases; the rest go to
the model in large batches, which picks topics from a fixed list. Python owns
the topic names, so a reply can only choose among them, never a channel.
"""

import time
from collections import deque

from .ranking import contains

AI_MODES = ("off", "shadow", "on")

# Collection checkpoint name for sources that belong to no topic of their own.
SHARED_TOPIC = "_shared"

DEFAULTS = {
    "enabled": True,
    "ai": "shadow",
    "interval_minutes": 60,
    "max_topics_per_story": 1,
    "max_ai_calls_per_day": 24,
    "ai_batch_size": 40,
    "max_age_hours": 24,
}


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


class CallBudget:
    """Rolling 24-hour cap on routing model calls (in memory; resets on restart)."""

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

    def spend(self) -> None:
        self._calls.append(time.time())
