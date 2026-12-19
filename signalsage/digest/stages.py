"""The publish pipeline as named, pluggable stages.

``DigestPipeline.publish`` sets up a :class:`Run` (destinations, reservations,
the topic's profile and keywords, its candidates) and then runs the topic's
stages in order, each reading and updating the run:

    dedupe → filter → score → alert → cluster → select → summarize → headlines → enqueue

A topic configures stages rather than replacing them:

- ``filter:``    structured criteria on a story's ``facts`` (see :func:`facts_match`)
- ``enrich:``    enrichers run on selected stories (``signalsage.digest.enrichers``)
- ``summarize:`` ``auto`` (default: facts when a story has them, else the model),
                 ``llm`` or ``facts``
- ``stages:``    an explicit stage list, for a topic that needs a different flow

Register a new stage with ``@stage("name")``; it receives the run.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from signalsage.llm.base import LLMRateLimitError

from .enrichers import facts_text
from .ranking import (
    affected_count,
    contains_any,
    score_article,
    semantic_feedback_bonus,
    similar_story,
)
from .summarizer import SummaryValidationError, excerpt_summary

logger = logging.getLogger(__name__)

# The global urgent route only posts stories published (or first seen) this
# recently; digest.urgent.max_age_hours overrides it. 12 h still covers what was
# published overnight (quiet hours) for the morning, but a day-old story isn't urgent.
URGENT_MAX_AGE_SECONDS = 12 * 3600


def urgent_max_age_seconds(settings: dict) -> float:
    hours = (settings.get("urgent") or {}).get("max_age_hours")
    return float(hours) * 3600 if hours is not None else URGENT_MAX_AGE_SECONDS


SUMMARY_MODES = ("auto", "llm", "facts")


class TranscriptPending(ValueError):
    """The show's published transcript isn't out yet; retry on a later run."""


@dataclass
class Run:
    """One publish run of one topic: its settings, working sets and metrics."""

    pipeline: Any
    topic: dict
    top_n: int
    progress: Callable[[str], Awaitable[object]] | None
    urgent: bool
    urgent_route: bool
    alert_terms: list[str] | None
    started: float
    metrics: dict
    destinations: list
    reservations: dict
    urgent_seen: list
    include: list
    exclude: list
    profile: dict
    threshold: float
    profile_key: str
    feedback: dict
    sources_by_url: dict
    candidates: list[dict]
    cand_vecs: dict = field(default_factory=dict)
    recent_vecs: dict = field(default_factory=dict)
    liked_vecs: list = field(default_factory=list)
    disliked_vecs: list = field(default_factory=list)
    # The urgent route ranks topics together, then prepares only the winners.
    defer_preparation: bool = False
    clustered: list[dict] = field(default_factory=list)
    selected: list[dict] = field(default_factory=list)
    tried: set[str] = field(default_factory=set)
    headlines: list[dict] = field(default_factory=list)
    # Per destination, like reservations but counting headline-only links too.
    headline_reservations: dict = field(default_factory=dict)

    @property
    def store(self):
        return self.pipeline.store

    async def reject(self, article: dict, score: float, reasons: list[str]) -> None:
        await self.store.acall(
            "decision",
            self.topic["name"],
            article["id"],
            self.profile_key,
            "rejected",
            score,
            reasons,
        )
        self.metrics["rejected"] += 1

    async def reject_many(self, rejected: list[tuple[dict, float, list[str]]]) -> None:
        """:meth:`reject` for many stories, written in one transaction."""
        if not rejected:
            return
        await self.store.acall(
            "decisions",
            self.topic["name"],
            self.profile_key,
            "rejected",
            [(article["id"], score, reasons) for article, score, reasons in rejected],
        )
        self.metrics["rejected"] += len(rejected)


Stage = Callable[[Run], Awaitable[None]]
STAGES: dict[str, Stage] = {}
DEFAULT_STAGES = (
    "dedupe",
    "filter",
    "score",
    "alert",
    "cluster",
    "select",
    "summarize",
    "headlines",
    "enqueue",
)


def stage(name: str) -> Callable[[Stage], Stage]:
    def register(func: Stage) -> Stage:
        STAGES[name] = func
        return func

    return register


def topic_stages(topic: dict) -> list[str]:
    return list(topic.get("stages") or DEFAULT_STAGES)


# ---------------------------------------------------------------------- #
# Facts criteria                                                         #
# ---------------------------------------------------------------------- #


def facts_match(article: dict, criteria: dict | None) -> bool:
    """True when *article*'s facts meet *criteria*.

    Each key other than ``hints`` names a fact and lists its allowed values
    (case-insensitive): ``{"country": ["AU"]}``. A stated fact is trusted.
    When the fact is missing, ``hints`` (regular expressions) decide, matched
    against the headline and the ``victim``/``domain`` facts. With only
    ``hints``, a hint must match.
    """
    if not criteria:
        return True
    facts = article.get("facts") or {}
    hints = [str(h) for h in criteria.get("hints") or []]
    text = " ".join(
        str(v) for v in (article.get("title"), facts.get("victim"), facts.get("domain")) if v
    )

    def hinted() -> bool:
        return any(re.search(h, text, re.I) for h in hints)

    keys = [k for k in criteria if k != "hints"]
    if not keys:
        return hinted()
    for key in keys:
        allowed = criteria[key]
        allowed = allowed if isinstance(allowed, list) else [allowed]
        value = facts.get(key)
        if value in (None, ""):
            if not hinted():
                return False
        elif str(value).lower() not in {str(a).lower() for a in allowed}:
            return False
    return True


# ---------------------------------------------------------------------- #
# Stages                                                                 #
# ---------------------------------------------------------------------- #


@stage("dedupe")
async def dedupe(run: Run) -> None:
    """Drop stories every destination (or the urgent channel) already has."""
    # Candidates x recent deliveries comparisons: CPU work, kept off the event
    # loop so Slack and the health server stay responsive on a large topic.
    run.candidates = await asyncio.to_thread(_dedupe, run)


def _dedupe(run: Run) -> list[dict]:
    keep = []
    for article in run.candidates:
        art_vec = run.cand_vecs.get(article["id"])
        if all(
            run.store.reserved(run.reservations[dest], article, art_vec, run.recent_vecs)
            for dest in run.reservations
        ) or any(
            run.store.reserved(seen, article, art_vec, run.recent_vecs) for seen in run.urgent_seen
        ):
            run.metrics["deduplicated"] += 1
            continue
        keep.append(article)
    return keep


@stage("filter")
async def filter_facts(run: Run) -> None:
    """Keep stories whose facts meet the topic's ``filter:`` criteria."""
    criteria = run.topic.get("filter")
    if not criteria:
        return
    keep, rejected = [], []
    for article in run.candidates:
        if facts_match(article, criteria):
            keep.append(article)
        else:
            run.metrics["filtered"] = run.metrics.get("filtered", 0) + 1
            rejected.append((article, 0.0, ["Outside the topic filter"]))
    await run.reject_many(rejected)
    run.candidates = keep


@stage("score")
async def score(run: Run) -> None:
    # Every candidate x every profile term: CPU work, kept off the event loop.
    scored = await asyncio.to_thread(_score_all, run)
    keep, rejected = [], []
    for article, value, reasons, veto in scored:
        if veto or value <= 0:
            rejected.append((article, value, reasons))
            continue
        article.update(relevance_score=value, reasons=reasons)
        keep.append(article)
    await run.reject_many(rejected)
    run.candidates = keep


def _score_all(run: Run) -> list[tuple[dict, float, list[str], bool]]:
    scored = []
    for article in run.candidates:
        if run.pipeline.summarizer is None and summary_mode(run.topic, article) != "facts":
            continue
        art_vec = run.cand_vecs.get(article["id"])
        sem_bonus, sem_reason = semantic_feedback_bonus(art_vec, run.liked_vecs, run.disliked_vecs)
        value, reasons, veto = score_article(
            article,
            run.profile,
            run.include,
            run.exclude,
            run.feedback,
            open_topic=not run.include,
            semantic_bonus=sem_bonus,
            semantic_reason=sem_reason,
        )
        if article.get("routed") and not veto and value < run.threshold:
            # Routing already judged it relevant here; don't ask again.
            value = run.threshold
            reasons.append(f"Routed: {article['routed']}")
        elif article.get("judged_relevant") and not veto and value < run.threshold:
            # An earlier run's model said relevant, but it missed the cut then.
            value = run.threshold
            reasons.append("Judged relevant in an earlier run")
        scored.append((article, value, reasons, veto))
    return scored


def _alert_text(article: dict) -> str:
    """What alert terms are matched against: headline, summary, and a listing's domain."""
    facts = article.get("facts") or {}
    return " ".join(
        str(v) for v in (article["title"], article.get("summary"), facts.get("domain")) if v
    )


def alert_min_affected(topic: dict, urgent_route: bool) -> int:
    """The topic's ``alert_min_affected``: a story stating at least this many
    affected people or records alerts as if it named an alert term.

    Like ``alert_keywords``, a watch topic's applies to its own alerts, not the
    global urgent route (which it joins only through ``urgent_keywords``).
    """
    if urgent_route and topic.get("watch_mode"):
        return 0
    return int(topic.get("alert_min_affected") or 0)


@stage("alert")
async def alert(run: Run) -> None:
    """Urgent runs keep only new stories that name an alert term, or that state
    at least ``alert_min_affected`` affected people or records.

    A watch topic with a ``filter`` and no alert criteria alerts on every story
    the filter passes: the filter is its alert criterion. A leak listing's
    domain counts as text, so ``.gov.au`` victims match "gov".
    """
    if not run.urgent:
        return
    terms = run.alert_terms if run.alert_terms is not None else run.topic.get("alert_keywords")
    minimum = alert_min_affected(run.topic, run.urgent_route)
    if not terms and not minimum and run.topic.get("filter") and not run.urgent_route:
        return
    # Thousands of candidates x regexes: CPU work, kept off the event loop.
    run.candidates = await asyncio.to_thread(_alert_matches, run, terms or [], minimum)


def urgent_stages(stages: list[str]) -> list[str]:
    """The stages an urgent pass runs before ``summarize``, ``alert`` first.

    The alert check keeps a few stories in a hundred and only reads their
    text; dedupe and scoring then see just those. Each is a filter, so the
    order doesn't change which stories remain.
    """
    before = stages[: stages.index("summarize")]
    return [n for n in before if n == "alert"] + [n for n in before if n != "alert"]


def urgent_fresh(run: Run) -> list[dict]:
    """The candidates new enough for the urgent route: older matches wait for
    the normal digest. Published time, else first seen."""
    cutoff = run.started - urgent_max_age_seconds(run.pipeline.settings)
    return [
        article
        for article in run.candidates
        if (article.get("published_ts") or article.get("collected") or run.started) >= cutoff
    ]


def _alert_matches(run: Run, terms: list[str], minimum: int) -> list[dict]:
    keep = []
    for article in urgent_fresh(run) if run.urgent_route else run.candidates:
        text = _alert_text(article)
        if contains_any(text, terms) or (minimum and affected_count(text) >= minimum):
            keep.append(article)
    return keep


@stage("cluster")
async def cluster(run: Run) -> None:
    """Rank, then fold stories about the same event into their best version."""
    run.clustered = await asyncio.to_thread(_cluster, run)


def is_selective(run: Run) -> bool:
    """Whether quiet runs prefer posting nothing over padding with weak/stale stories."""
    if run.urgent or run.topic.get("watch_mode"):
        return False
    return bool(run.topic.get("selective", run.pipeline.settings.get("selective", False)))


def effective_score(run: Run, article: dict, now: float) -> float:
    """Relevance score less ``age_penalty_per_day`` for each day since the story appeared."""
    per_day = float(
        run.topic.get("age_penalty_per_day", run.pipeline.settings.get("age_penalty_per_day", 0.5))
    )
    seen = article.get("published_ts") or article.get("collected") or now
    days = max(0.0, now - float(seen)) / 86400
    return float(article["relevance_score"]) - per_day * days


def auto_threshold(run: Run) -> float:
    """Score needed to qualify without a Gemini relevance check."""
    if is_selective(run):
        return max(float(run.threshold) + 3.0, 5.5)
    return float(run.threshold)


def min_importance(run: Run) -> int:
    """Minimum 1-5 Gemini importance score required when ``selective`` is enabled."""
    return int(run.topic.get("min_importance", run.pipeline.settings.get("min_importance", 4)))


def rank_key(run: Run, now: float):
    """Score, less ``age_penalty_per_day`` for each day since the story appeared.

    Stories that missed one run's cut stay candidates for later runs; the
    penalty lets them compete with fresh ones without a strong but days-old
    story outranking today's news.
    """

    def key(article: dict) -> tuple[float, float]:
        seen = article.get("published_ts") or article.get("collected") or now
        return (effective_score(run, article, now), float(seen))

    return key


def earlier_label(run: Run, article: dict, now: float) -> str:
    """ "earlier headline" and/or "N days old" for a story posted after its moment.

    Python-owned, never from the model. A story shown before as a headline-only
    link is in a destination's headline snapshot but not its full one.
    """
    parts = []
    keys = {article["id"], article.get("identity")}
    if any(keys & ids for ids, _ in run.headline_reservations.values()):
        parts.append("earlier headline")
    seen = article.get("published_ts") or article.get("collected") or now
    days = int(max(0.0, now - float(seen)) // 86400)
    if days:
        parts.append(f"{days} day{'s' if days > 1 else ''} old")
    return ", ".join(parts)


def _cluster(run: Run) -> list[dict]:
    rank = rank_key(run, time.time())
    ranked = sorted(run.candidates, key=rank, reverse=True)
    clustered: list[dict] = []
    for article in ranked:
        vec_a = run.cand_vecs.get(article["id"])
        rep = next(
            (
                existing
                for existing in clustered
                # Versions of one story (one victim from several trackers) are one story.
                if (article.get("identity") and article.get("identity") == existing.get("identity"))
                or similar_story(article, existing, vec_a, run.cand_vecs.get(existing["id"]))
            ),
            None,
        )
        if rep is not None:
            run.metrics["deduplicated"] += 1
            src = str(article.get("source_name") or "").strip()
            others = rep.setdefault("other_sources", [])
            if src and src != rep.get("source_name") and src not in others:
                others.append(src)
                base = rep.setdefault("_base_score", rep["relevance_score"])
                rep["relevance_score"] = base + min(1.5, 0.5 * len(others))
                rep["reasons"] = [r for r in rep["reasons"] if not r.startswith("Covered by ")]
                rep["reasons"].append(f"Covered by {len(others) + 1} sources")
        else:
            clustered.append(article)
    clustered.sort(key=rank, reverse=True)
    return clustered


@stage("select")
async def select(run: Run) -> None:
    """Pick up to top_n stories: a bounded window, the model for borderline ones."""
    p = run.pipeline
    now = time.time()
    selective = is_selective(run)
    auto_bar = auto_threshold(run)
    # Bound model work even when a feed or first-install backlog is large:
    # at most top_n * 2 distinct stories (capped to llm_batch_size in selective
    # mode so judging stays a single batched call), with a soft per-source
    # diversity cap that backfills if needed.
    window_limit = run.top_n * 2
    if selective:
        batch_cap = int(p.settings.get("llm_batch_size", 8))
        if batch_cap > 0:
            window_limit = min(window_limit, max(run.top_n, batch_cap))
    max_per_source = max(
        0, int(run.topic.get("max_per_source", p.settings.get("max_per_source", 2)))
    )
    window: list[dict] = []
    deferred_source: list[dict] = []
    source_counts: dict[str, int] = {}
    for article in run.clustered:
        if len(window) >= window_limit:
            break
        if time.monotonic() < p._generation_retry.get(article["id"], 0):
            continue
        if selective and effective_score(run, article, now) <= 0:
            continue
        src_key = str(article.get("source_url") or article.get("source_name") or "").strip()
        if max_per_source > 0 and src_key and source_counts.get(src_key, 0) >= max_per_source:
            deferred_source.append(article)
            continue
        window.append(article)
        if src_key:
            source_counts[src_key] = source_counts.get(src_key, 0) + 1
    for article in deferred_source:
        if len(window) >= window_limit:
            break
        window.append(article)
    if selective and p.summarizer is not None:
        borderline = [a for a in window if summary_mode(run.topic, a) != "facts"]
    elif selective:
        borderline = [
            a
            for a in window
            if summary_mode(run.topic, a) != "facts"
            and not a.get("judged_relevant")
            and not a.get("routed")
            and effective_score(run, a, now) < auto_bar
        ]
    else:
        borderline = [a for a in window if a["relevance_score"] < run.threshold]
    judge_ids = {a["id"] for a in borderline}
    verdicts: dict = {}
    if borderline and p.summarizer is not None:
        judge_profile = {**run.profile, "keywords": run.include, "topic_name": run.topic["name"]}
        if selective:
            judge_profile["selective"] = True
            judge_profile["min_importance"] = min_importance(run)
        if run.topic.get("description"):
            judge_profile["topic_description"] = str(run.topic["description"]).strip()
        if hasattr(run.store, "recent_feedback_headlines"):
            liked_ex, disliked_ex = await run.store.acall("recent_feedback_headlines", 8)
            if liked_ex:
                judge_profile["liked_examples"] = liked_ex
            if disliked_ex:
                judge_profile["disliked_examples"] = disliked_ex
        verdicts = await p._judge_all(borderline, judge_profile)
    for article in window:
        if len(run.selected) >= run.top_n:
            break
        run.tried.add(article["id"])
        try:
            if article["id"] in judge_ids:
                if p.summarizer is None:
                    continue
                verdict = verdicts.get(article["id"]) or ValueError("No relevance verdict")
                if isinstance(verdict, Exception):
                    raise verdict
                relevant, reason = verdict
                if not relevant:
                    await run.reject(article, article["relevance_score"], [reason])
                    continue
                if selective:
                    article["_selective_approved"] = True
                article["reasons"].append(reason)
            if run.defer_preparation and article["id"] in judge_ids:
                await run.store.acall(
                    "decision",
                    run.topic["name"],
                    article["id"],
                    run.profile_key,
                    "relevant",
                    article["relevance_score"],
                    article["reasons"],
                )
            if run.defer_preparation or await prepare_selected(run, article):
                run.selected.append(article)
        except Exception as exc:
            run.metrics["failed"] += 1
            p._generation_retry[article["id"]] = time.monotonic() + 300
            logger.warning("Article %s remains pending: %s", article["id"][:12], exc)
    # Handle verdicts for window stories past top_n:
    # - In selective mode, mark approved extras so headlines() can include them
    #   on this run, reject explicitly rejected ones immediately, and do NOT
    #   persist overflow as "relevant" across quiet future runs.
    # - In non-selective mode, remember approved overflow so a later run can
    #   pick it without paying for the same model call again.
    for article in window:
        verdict = verdicts.get(article["id"])
        if article["id"] in run.tried or not isinstance(verdict, tuple):
            continue
        if selective:
            if verdict[0]:
                article["_selective_approved"] = True
            else:
                await run.reject(article, article["relevance_score"], [verdict[1]])
            continue
        if not verdict[0]:
            continue
        await run.store.acall(
            "decision",
            run.topic["name"],
            article["id"],
            run.profile_key,
            "relevant",
            article["relevance_score"],
            [*article["reasons"], verdict[1]],
        )


async def prepare_selected(run: Run, article: dict) -> bool:
    p = run.pipeline
    await run.store.acall(
        "decision",
        run.topic["name"],
        article["id"],
        run.profile_key,
        "selected",
        article["relevance_score"],
        article["reasons"],
    )
    try:
        prepared = await p.prepare(
            article,
            run.sources_by_url.get(article.get("source_url", "")),
            run.include,
            enrichers=run.topic.get("enrich"),
        )
        article.update(prepared)
        article["earlier"] = earlier_label(run, article, time.time())
        return True
    except TranscriptPending as exc:
        run.metrics["deferred"] = run.metrics.get("deferred", 0) + 1
        logger.info("Article %s deferred: %s", article["id"][:12], exc)
    except Exception as exc:
        run.metrics["failed"] += 1
        p._generation_retry[article["id"]] = time.monotonic() + 300
        logger.warning("Article %s remains pending: %s", article["id"][:12], exc)
    return False


def summary_mode(topic: dict, article: dict) -> str:
    mode = str(topic.get("summarize") or "auto").strip().lower()
    if mode == "auto":
        return "facts" if article.get("facts") else "llm"
    return mode


@stage("summarize")
async def summarize(run: Run) -> None:
    """Give every selected story a card: from facts, the cache, or the model."""
    p = run.pipeline
    cache_key = getattr(p.summarizer, "cache_key", None)
    awaiting: list[dict] = []
    for article in run.selected:
        if summary_mode(run.topic, article) == "facts":
            text = facts_text(article)
            article["card"] = p._card(article, {"summary": text, "evidence": ""})
            article["card"]["content_kind"] = "source facts"
            run.metrics["facts"] = run.metrics.get("facts", 0) + 1
        elif article.get("cached_summary") and article.get("summary_key") == cache_key:
            article["card"] = p._card(article, json.loads(article["cached_summary"]))
            run.metrics["cached"] += 1
        else:
            awaiting.append(article)
    if not awaiting:
        return
    if run.progress:
        titles = "; ".join(a["title"][:60] for a in awaiting[:3])
        await run.progress(f"Summarizing {len(awaiting)}: {titles}")
    results = await p._summarize_all(awaiting, run.profile, run.include)
    for article in awaiting:
        result = results.get(article["id"]) or RuntimeError("No summary produced")
        try:
            if isinstance(result, SummaryValidationError):
                # At temperature 0 a retry fails identically, so post a
                # verbatim excerpt instead. It's cached under this
                # model/prompt key; a model change gets a fresh attempt.
                logger.info("Article %s: %s; quoting it", article["id"][:12], result)
                summary = excerpt_summary(article)
                run.metrics["quoted"] = run.metrics.get("quoted", 0) + 1
            elif isinstance(result, LLMRateLimitError):
                # Out of model quota: post the story as a quoted excerpt
                # now rather than holding it. Not cached, so a later
                # selection under a fresh quota can still summarise it.
                logger.warning("Article %s: %s; quoting it", article["id"][:12], result)
                article["card"] = p._card(article, excerpt_summary(article))
                run.metrics["quoted"] = run.metrics.get("quoted", 0) + 1
                continue
            elif isinstance(result, Exception):
                raise result
            else:
                summary = result
                run.metrics["summaries"] += 1
            await run.store.acall("cache_summary", article["id"], cache_key, json.dumps(summary))
            article["card"] = p._card(article, summary)
        except Exception as exc:
            run.metrics["failed"] += 1
            p._generation_retry[article["id"]] = time.monotonic() + 300
            run.selected.remove(article)
            logger.warning("Article %s remains pending: %s", article["id"][:12], exc)


@stage("headlines")
async def headlines(run: Run) -> None:
    """The next-best confident matches ride along as headline-only links.

    No model work. A story shown this way is never a headline link again, but
    stays a candidate: a later, quieter run can still summarize it.
    """
    if not run.selected:
        return
    now = time.time()
    selective = is_selective(run)
    auto_bar = auto_threshold(run)
    count = (
        0
        if run.urgent
        else int(run.topic.get("headline_count", run.pipeline.settings.get("headline_count", 5)))
    )
    for article in run.clustered:
        if len(run.headlines) >= count:
            break
        vec_a = run.cand_vecs.get(article["id"])
        if selective:
            if run.pipeline.summarizer is not None:
                confident = bool(article.get("_selective_approved"))
            else:
                eff = effective_score(run, article, now)
                confident = eff >= auto_bar
        else:
            confident = article["relevance_score"] >= run.threshold
        if (
            article["id"] in run.tried
            or not confident
            or (
                run.headline_reservations
                and all(
                    run.store.reserved(shown, article, vec_a, run.recent_vecs)
                    for shown in run.headline_reservations.values()
                )
            )
            or any(
                similar_story(article, other, vec_a, run.cand_vecs.get(other["id"]))
                for other in run.selected + run.headlines
            )
        ):
            continue
        run.headlines.append(article)


@stage("enqueue")
async def enqueue(run: Run) -> None:
    """Persist one outbox message per destination (or per story, when individual)."""
    p = run.pipeline
    individual = p.post_mode(run.topic) == "individual"
    for destination, notify, channel in run.destinations:
        articles = [
            a
            for a in run.selected
            if "card" in a
            and not run.store.reserved(
                run.reservations[destination], a, run.cand_vecs.get(a["id"]), run.recent_vecs
            )
        ]
        if not articles:
            continue
        shown = run.headline_reservations.get(destination, run.reservations[destination])
        extras = [
            a
            for a in run.headlines
            if not run.store.reserved(shown, a, run.cand_vecs.get(a["id"]), run.recent_vecs)
        ]
        # "combined": every story in one message. "individual": one message
        # per story, with the headline-only extras on the last one.
        groups = [[a] for a in articles] if individual else [articles]
        for number, group in enumerate(groups, 1):
            group_extras = extras if number == len(groups) else []
            body = p._digest_body(
                channel,
                group,
                group_extras,
                run.urgent,
                run.urgent_route,
                single=individual,
                icon=str(run.topic.get("icon") or ""),
            )
            owner = getattr(notify, "__self__", None)
            if owner is not None and hasattr(owner, "digest_payloads"):
                body["payloads"] = owner.digest_payloads(
                    run.topic["name"], body["summary"], body["meta"]
                )
            await run.store.acall(
                "enqueue", destination, run.topic["name"], body, group, group_extras
            )
        run.metrics["queued"] += len(articles)
        run.metrics["headlines"] = len(extras)
