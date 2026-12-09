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
from collections.abc import Callable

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
    "margin_route": 0.03,
    "margin_uncertain": 0.02,
    "min_examples": 20,
    "example_days": 7,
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


class TopicProfile:
    """What a topic's stories look like: the average of its own sources' recent
    stories, and how close its typical story is to that average."""

    def __init__(self, vectors: list[list[float]]):
        dims = len(vectors[0])
        mean = [sum(v[i] for v in vectors) / len(vectors) for i in range(dims)]
        self.centroid = unit(mean)
        sims = sorted(similarity(v, self.centroid) for v in vectors)
        # 10th percentile: nine in ten of the topic's own stories are this close.
        self.floor = sims[len(sims) // 10]
        self.count = len(vectors)


def embedding_decision(
    vector: list[float],
    choices: list[str],
    home: list[str],
    profiles: dict[str, TopicProfile],
    slots: int,
    margin_route: float,
    margin_uncertain: float,
) -> tuple[list[tuple[str, float]], list[str], float | None]:
    """(topics to route with their lead, topics still uncertain, best lead).

    The story is compared with every candidate topic and with the topics it
    already belongs to (*home*). A candidate routes when the story is at least
    as close as that topic's typical story (its floor) AND closer to it than to
    any other topic by *margin_route*. Near misses are uncertain (left for the
    model); the rest are ruled out. Candidates with no profile yet (too few
    examples) are always uncertain. The best lead (None without profiles) is
    for logging the spread, to tune the margins.
    """
    sims = {
        name: similarity(vector, profiles[name].centroid)
        for name in {*choices, *home}
        if name in profiles
    }
    routed: list[tuple[str, float]] = []
    uncertain: list[str] = []
    best: float | None = None
    for name in choices:
        if name not in profiles:
            uncertain.append(name)
            continue
        sim = sims[name]
        others = [s for other, s in sims.items() if other != name]
        lead = sim - max(others) if others else margin_route
        best = lead if best is None else max(best, lead)
        floor = profiles[name].floor
        if sim >= floor and lead >= margin_route:
            routed.append((name, lead))
        elif sim >= floor - margin_uncertain and lead > -margin_uncertain:
            uncertain.append(name)
    routed.sort(key=lambda item: item[1], reverse=True)
    return routed[:slots], uncertain, best


class CallBudget:
    """Rolling 24-hour cap on model requests (optionally persisted via callbacks)."""

    def __init__(
        self,
        per_day: int,
        load: Callable[[], list[float]] | None = None,
        save: Callable[[list[float]], None] | None = None,
    ):
        self.per_day = max(0, int(per_day))
        self._save = save
        initial: list[float] = []
        if load is not None:
            try:
                initial = [float(t) for t in (load() or [])]
            except Exception:
                initial = []
        self._calls: deque[float] = deque(sorted(initial))
        self._trim(time.time())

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
        self._trim(now)
        if self._save is not None:
            try:
                self._save(list(self._calls))
            except Exception:
                pass
