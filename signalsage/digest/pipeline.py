"""Article collection, selection, enrichment and durable delivery orchestration."""

import asyncio
import json
import logging
import time
from collections.abc import Callable
from datetime import datetime
from zoneinfo import ZoneInfo

from signalsage.llm.base import LLMRateLimitError

from . import reddit, themes
from .collection import collect_source, fetch_article_text
from .enrichers import ENRICHERS
from .fetcher import _transcribe_audio, clean_title, parse_lookback
from .ranking import (
    fingerprint,
    similar_story,
)
from .routing import (
    CallBudget,
    TopicProfile,
    embedding_decision,
    embedding_text,
    keyword_score,
    routed_topics,
    routing_settings,
    vetoed,
)
from .stages import (
    STAGES,
    URGENT_MAX_AGE_SECONDS,  # noqa: F401  (re-exported)
    Run,
    TranscriptPending,
    facts_match,
    prepare_selected,
    rank_key,
    topic_stages,
    urgent_fresh,
    urgent_max_age_seconds,
    urgent_stages,
)
from .store import ArticleStore
from .transcripts import fetch_transcript, select_passages, transcript_url

logger = logging.getLogger(__name__)

# The outbox "topic" of theme posts (also the Slack/Discord notification label).
THEMES_TOPIC = "Developing stories"


class DigestPipeline:
    def __init__(
        self,
        summarizer,
        notifiers,
        store: ArticleStore,
        keywords,
        profile=None,
        processor=None,
        transcriber=None,
        settings=None,
    ):
        self.summarizer = summarizer
        self.notifiers = notifiers
        self.store = store
        self.keywords = keywords
        self.profile = profile or {}
        self.processor = processor
        # async (path, mime) -> transcript, e.g. GeminiLLM.transcribe; None = off.
        self.transcriber = transcriber
        self.settings = settings or {}
        # Topics whose queued posts are delivered even outside active hours.
        self.always_deliver: set[str] = set()
        self._collection_lock = asyncio.Lock()
        self._publish_lock = asyncio.Lock()
        # Within one urgent pass, every topic's run shares the urgent channel's
        # reservations and the feedback; None outside a pass.
        self._pass_cache: dict | None = None
        self._delivery_lock = asyncio.Lock()
        self._fetch_limit = asyncio.Semaphore(4)
        self._source_cache: dict = {}
        self._backoff_logged: set[str] = set()  # sources whose backoff was logged
        self._generation_retry: dict[str, float] = {}
        # Every configured source by URL, for per-source settings of routed stories.
        self.source_config: dict[str, dict] = {}
        routing = routing_settings(self.settings)

        def _budget_loader(key: str):
            if not hasattr(self.store, "get_kv"):
                return None

            def _load() -> list[float]:
                raw = self.store.get_kv(key)
                return json.loads(raw) if raw else []

            return _load

        def _budget_saver(key: str):
            if not hasattr(self.store, "set_kv"):
                return None

            def _save(calls: list[float]) -> None:
                self.store.set_kv(key, json.dumps(calls))

            return _save

        self._route_budget = CallBudget(
            routing["max_ai_calls_per_day"],
            load=_budget_loader("budget:route_ai"),
            save=_budget_saver("budget:route_ai"),
        )
        # The embedding free tier counts every text as a request.
        self._embed_budget = CallBudget(
            routing["max_embed_stories_per_day"],
            load=_budget_loader("budget:embed"),
            save=_budget_saver("budget:embed"),
        )
        self._next_ai_route = 0.0
        # Theme passes: the last shortlist sent per destination (an unchanged
        # one isn't sent again) and baseline term counts, refreshed every 6 h.
        self._theme_last_shortlist: dict[str, str] = {}
        self._theme_baseline: dict[tuple, tuple[float, object]] = {}
        reddit.configure(self.settings.get("reddit"))

    async def collect(self, topic: dict) -> int:
        retry_hours = float(self.settings.get("source_retry_hours", 6))
        async with self._collection_lock:

            async def fetch(source):
                async with self._fetch_limit:
                    cached = self._source_cache.get(source["url"])
                    if cached and time.monotonic() - cached[0] < 60:
                        return source, cached[1], cached[2], cached[3]
                    if hasattr(self.store, "source_backoff"):
                        down = await self.store.acall(
                            "source_backoff", topic["name"], source["url"], retry_hours
                        )
                        if down:
                            # Down for hours (e.g. a feed that blocks cloud IPs):
                            # don't spend a request, or Reddit's minute of spacing,
                            # on it every collection. Its checkpoint is untouched.
                            if source["url"] not in self._backoff_logged:
                                self._backoff_logged.add(source["url"])
                                logger.info(
                                    "Source %s has failed for %.0f h; retrying every %g h",
                                    source.get("name"),
                                    down,
                                    retry_hours,
                                )
                            return source, None, None, {}
                    validators = (
                        await self.store.acall("source_validators", topic["name"], source["url"])
                        if hasattr(self.store, "source_validators")
                        else {}
                    )
                    src_arg = {**source, "_validators": dict(validators)} if validators else source
                    try:
                        items, error = await collect_source(src_arg)
                    except Exception as exc:
                        items, error = [], str(exc)
                    val_out = src_arg.get("_validators") or {}
                    self._source_cache[source["url"]] = (time.monotonic(), items, error, val_out)
                    return source, items, error, val_out

            results = await asyncio.gather(*(fetch(s) for s in topic.get("sources", [])))
            added = 0
            for source, items, error, validators in results:
                if items is None:
                    continue  # backed off: not attempted this time
                cutoff = None
                # A lookback is only a first-install bootstrap bound. Thereafter examine
                # every available feed entry, including delayed/out-of-order publications.
                if await self.store.acall("checkpoint", topic["name"], source["url"]) is None:
                    seconds = (
                        parse_lookback(topic.get("lookback"))
                        or int(self.settings.get("bootstrap_days", 7)) * 86400
                    )
                    cutoff = time.time() - seconds
                ingest_kwargs: dict = {"bootstrap_cutoff": cutoff}
                if validators:
                    ingest_kwargs.update(
                        etag=validators.get("etag"),
                        last_modified=validators.get("last_modified"),
                        not_modified=bool(validators.get("not_modified")),
                    )
                added += await self.store.acall(
                    "ingest", topic["name"], source, items, error, **ingest_kwargs
                )
                if error:
                    logger.warning("Source %s failed: %s", source.get("name"), error)
                else:
                    self._backoff_logged.discard(source["url"])
            return added

    async def collect_if_idle(self, topic: dict) -> int:
        """Collect *topic* now, unless a background collection is already running.

        Background collection runs every few minutes and can be slow (Reddit is
        fetched a minute apart), so a digest never waits on it: the articles it
        has already stored are recent enough to publish from.
        """
        if self._collection_lock.locked():
            logger.info("Collection in progress; %s publishes from stored articles", topic["name"])
            return 0
        return await self.collect(topic)

    def destinations(self, topic, override_channel=None):
        destinations = []
        channel = topic.get("digest_channel") or override_channel
        for index, notify in enumerate(self.notifiers):
            owner = getattr(notify, "__self__", None)
            if owner is not None and hasattr(owner, "digest_destination"):
                try:
                    platform, resolved = owner.digest_destination(channel)
                except ValueError as exc:
                    logger.error("Digest destination is invalid: %s", exc)
                    continue
            else:
                platform, resolved = f"notifier-{index}", channel
            destinations.append((f"{platform}:{resolved or 'default'}", notify, resolved))
        return destinations

    async def prepare(
        self,
        article: dict,
        source: dict | None = None,
        focus_terms: list[str] | None = None,
        enrichers: list[str] | None = None,
    ) -> dict:
        """Fetch a selected story's text and run its enrichers; cached with the story.

        *enrichers* names entries of ``ENRICHERS`` (default ``["cves"]`` while
        ``enrich_cves`` is on). A story with source ``facts`` is never fetched:
        its stored summary is all of its text.
        """
        if article.pop("_body_stored", False) and not article.get("body"):
            body, kind, stored = await self.store.acall("content", article["id"])
            if body:
                article.update(body=body, body_kind=kind, enrichment=stored)
        if article.get("body"):
            return article
        budget = int(self.settings.get("article_chars", 6000))
        body, kind = article.get("summary", ""), "feed excerpt"
        published_url = transcript_url(source or {}, article.get("title", ""))
        published = await fetch_transcript(published_url) if published_url else None
        if published_url and not published:
            # Human transcripts (e.g. GRC's for Security Now) land a few days
            # after the episode. Hold the episode for them rather than posting
            # from show notes; fall back only if one never appears.
            age = time.time() - (article.get("published_ts") or article.get("collected") or 0)
            if age < float(self.settings.get("transcript_wait_days", 4)) * 86400:
                raise TranscriptPending(f"Transcript not yet published: {published_url}")
            logger.info("No transcript at %s; using the feed description", published_url)
        if article.get("facts"):
            kind = "source facts"
        elif published:
            body, kind = published, "show transcript"
        elif article.get("whole_page"):
            kind = "source page"
        elif article.get("audio_url") and self.transcriber and not published_url:
            transcript = await _transcribe_audio(article["audio_url"], self.transcriber)
            if transcript:
                body, kind = transcript, "podcast transcript"
        elif (article.get("external_url") or article.get("link")) and self.settings.get(
            "fetch_article_text", True
        ):
            target_url = article.get("external_url") or article["link"]
            text = await fetch_article_text(
                target_url, int(self.settings.get("article_chars", 6000))
            )
            if text:
                body, kind = text, "article text"
        if kind in ("show transcript", "podcast transcript"):
            # A transcript runs to ~40-130k chars but the model reads `budget`;
            # send its most on-topic passages instead of the opening chatter.
            body = select_passages(body, article.get("title", ""), focus_terms or [], budget)
        if enrichers is None:
            enrichers = ["cves"] if self.settings.get("enrich_cves", True) else []
        enrichment: list[dict] = []
        for name in enrichers:
            try:
                enrichment.extend(await ENRICHERS[name](self, article, body))
            except Exception:
                logger.exception("Enricher %s failed for %s", name, article["id"][:12])
        body = body[: int(self.settings.get("article_chars", 6000))]
        await self.store.acall("cache_content", article["id"], body, kind, enrichment)
        article.update(body=body, body_kind=kind, enrichment=enrichment)
        return article

    @staticmethod
    def _card(article: dict, summary: dict) -> dict:
        # Source identity and relevance are never taken from model output.
        return {
            "art_id": article["id"],
            # Cleaned again here: articles stored before titles
            # were cleaned at fetch time can still hold markup.
            "headline": clean_title(article["title"])[:160],
            "url": article.get("external_url") or article["link"],
            "discussion_url": article.get("discussion_url") or "",
            "other_sources": article.get("other_sources") or [],
            "earlier": article.get("earlier") or "",
            "icon": "📰",
            "severity": "low",
            "summary": summary["summary"],
            "evidence": summary["evidence"],
            "relevance_reason": "; ".join(article["reasons"][:3]),
            "content_kind": (
                f"quoted excerpt of {article['body_kind']}"
                if summary.get("fallback")
                else article["body_kind"]
            ),
            "relevance_score": article["relevance_score"],
        }

    @property
    def _batch_size(self) -> int:
        try:
            return max(1, int(getattr(self.summarizer, "batch_size", 1) or 1))
        except (TypeError, ValueError):
            return 1

    async def _judge_all(self, articles: list[dict], profile: dict) -> dict:
        """{art_id: (relevant, reason) | Exception} for borderline articles.

        Batched backends judge up to batch_size articles per call; otherwise one
        call each. A non-ValueError (model down, quota gone) is recorded for every
        remaining article instead of paying another failed call per article.
        """
        out: dict = {}
        size = self._batch_size
        if size > 1:
            for start in range(0, len(articles), size):
                chunk = articles[start : start + size]
                try:
                    out.update(await self.summarizer.judge_relevance_batch(chunk, profile))
                except Exception as exc:
                    rest = chunk if isinstance(exc, ValueError) else articles[start:]
                    out.update({a["id"]: exc for a in rest})
                    if not isinstance(exc, ValueError):
                        break
            return out
        for index, article in enumerate(articles):
            try:
                out[article["id"]] = await self.summarizer.judge_relevance(article, profile)
            except Exception as exc:
                if isinstance(exc, ValueError):
                    out[article["id"]] = exc
                    continue
                out.update({a["id"]: exc for a in articles[index:]})
                break
        return out

    async def _summarize_all(self, articles: list[dict], profile: dict, include) -> dict:
        """{art_id: summary dict | Exception}, batched when the backend allows it."""
        size = self._batch_size
        if size > 1:
            interests = list(dict.fromkeys([*(profile.get("topics") or {}), *(include or [])]))
            out: dict = {}
            for start in range(0, len(articles), size):
                chunk = articles[start : start + size]
                out.update(await self.summarizer.summarize_batch(chunk, interests))
                fatal = [
                    r
                    for r in out.values()
                    if isinstance(r, Exception) and not isinstance(r, ValueError)
                ]
                if fatal:
                    out.update({a["id"]: fatal[0] for a in articles[start + size :]})
                    break
            return out
        out = {}
        for index, article in enumerate(articles):
            try:
                out[article["id"]] = await self.summarizer.summarize_article(article)
            except Exception as exc:
                if isinstance(exc, ValueError):
                    out[article["id"]] = exc
                    continue
                # Unavailable model: don't pay another timeout per article.
                out.update({a["id"]: exc for a in articles[index:]})
                break
        return out

    async def publish(
        self,
        topic: dict,
        top_n: int,
        override_channel=None,
        progress=None,
        urgent=False,
        delivery_allowed=None,
        alert_terms=None,
        channel=None,
    ):
        """Select, summarize and queue *topic*'s best stories, through its stages.

        ``urgent`` keeps only stories matching an alert term (``alert_terms``,
        else the topic's ``alert_keywords``). ``channel`` forces the destination,
        which the global urgent route uses to post any topic's alerts to one
        channel; those runs are marked so they can be counted and deduplicated.
        See :mod:`signalsage.digest.stages` for the stages and topic options.
        """
        async with self._publish_lock:
            run = await self._start_run(
                topic,
                top_n,
                override_channel,
                progress,
                urgent,
                alert_terms,
                channel,
            )
            if run is None:
                return
            for name in topic_stages(topic):
                await STAGES[name](run)
            metrics = run.metrics
            metrics["seconds"] = round(time.time() - run.started, 3)
            if run.urgent_route and not metrics["queued"]:
                # Runs every collection for every topic: only alerts are news.
                logger.debug("Urgent check %s: %s", topic["name"], metrics)
            else:
                await self.store.acall("record_run", topic["name"], run.started, metrics)
                logger.info("Digest run %s: %s", topic["name"], metrics)
        await self.flush(allowed=delivery_allowed)

    async def publish_urgent(
        self,
        topics: list[tuple[dict, list[str] | None]],
        channel: str,
        limit: int,
        delivery_allowed: Callable,
    ) -> None:
        """The urgent route: rank every topic's qualifying stories together, then
        spend what's left of the rolling 24 h cap (*limit*) on the best ones."""
        async with self._publish_lock:
            if not delivery_allowed():
                return
            destinations = self.destinations({"digest_channel": channel})
            since = time.time() - 86400
            counts = [
                await self.store.acall("urgent_count", destination, since)
                for destination, _, _ in destinations
            ]
            limit -= max(counts, default=0)
            if limit <= 0:
                logger.info("Urgent cap reached; the rest wait for their digests")
                return

            ranked: list[tuple[tuple[float, float], dict, Run]] = []
            now = time.time()
            self._pass_cache = {}
            try:
                for topic, terms in topics:
                    stages = topic_stages(topic)
                    if "summarize" not in stages or "enqueue" not in stages:
                        continue
                    try:
                        run = await self._start_run(topic, limit, None, None, True, terms, channel)
                        if run is None:
                            continue
                        run.defer_preparation = True
                        run.candidates = urgent_fresh(run)
                        for name in urgent_stages(stages):
                            await STAGES[name](run)
                    except Exception:
                        # One broken topic mustn't stop the others' urgent stories.
                        logger.exception("Urgent check failed for %s", topic["name"])
                        continue
                    rank = rank_key(run, now)
                    ranked.extend((rank(article), article, run) for article in run.selected)
                    run.selected = []
            finally:
                self._pass_cache = None

            chosen: list[tuple[dict, Run]] = []
            for _, article, run in sorted(ranked, key=lambda entry: entry[0], reverse=True):
                vector = run.cand_vecs.get(article["id"])
                if any(
                    article["id"] == other["id"]
                    or (article.get("identity") and article["identity"] == other.get("identity"))
                    or similar_story(article, other, vector, other_run.cand_vecs.get(other["id"]))
                    for other, other_run in chosen
                ):
                    continue
                if await prepare_selected(run, article):
                    run.selected.append(article)
                    chosen.append((article, run))
                if len(chosen) == limit:
                    break

            runs = {run.topic["name"]: run for _, run in chosen}
            for run in runs.values():
                await STAGES["summarize"](run)
            # One post per story, each under its own topic and presentation.
            for article, run in chosen:
                run.selected = [article]
                if delivery_allowed():
                    await STAGES["enqueue"](run)
        await self.flush(allowed=delivery_allowed)

    # ------------------------------------------------------------------ #
    # Themes                                                               #
    # ------------------------------------------------------------------ #

    async def publish_themes(
        self, channel: str, topics: list[str], delivery_allowed: Callable | None = None
    ) -> dict:
        """One theme pass for *channel*, over the stories of *topics* (its topics).

        Finds bursting stories, has the model group them into the channel's
        active themes or new ones, posts each new theme once and adds later
        coverage to its thread. See :mod:`signalsage.digest.themes`.
        """
        metrics = {"shortlisted": 0, "assigned": 0, "new": 0, "replies": 0, "skipped": 0}
        if self.summarizer is None or not hasattr(self.summarizer, "group_themes"):
            return metrics
        cfg = themes.theme_settings(self.settings)
        async with self._publish_lock:
            if delivery_allowed is not None and not delivery_allowed():
                return metrics
            for destination, notify, resolved in self.destinations({"digest_channel": channel}):
                try:
                    await self._theme_pass(destination, notify, resolved, topics, cfg, metrics)
                except LLMRateLimitError as exc:
                    logger.warning("Theme pass for %s paused: %s", destination, exc)
                except Exception:
                    logger.exception("Theme pass failed for %s", destination)
        if any(metrics.values()):
            logger.info("Themes %s: %s", channel, metrics)
        await self.flush(allowed=delivery_allowed)
        return metrics

    async def _theme_pass(self, destination, notify, channel, topics, cfg, metrics) -> None:
        now = time.time()
        window_hours = float(cfg["window_hours"])
        baseline_days = float(cfg["baseline_days"])
        min_stories, min_outlets = int(cfg["min_stories"]), int(cfg["min_outlets"])
        pool = await self.store.acall("theme_pool", topics, now - window_hours * 3600)
        assigned = await self.store.acall("theme_assigned", destination)
        themes.annotate(pool)
        baseline = await self._baseline_counts(topics, now, window_hours, baseline_days)
        short, _ = await asyncio.to_thread(
            themes.shortlist,
            pool,
            baseline,
            baseline_days - window_hours / 24,
            window_hours,
            int(cfg["max_candidates"]),
            assigned,
        )
        metrics["shortlisted"] += len(short)
        active = await self._active_themes(destination, now, cfg)
        key = fingerprint([[s["id"] for s in short], [t["id"] for t in active]])
        if short and key != self._theme_last_shortlist.get(destination):
            groups = await self.summarizer.group_themes(short, active, min_stories, min_outlets)
            self._theme_last_shortlist[destination] = key
            await self._apply_theme_groups(destination, groups, cfg, metrics)
            active = await self._active_themes(destination, now, cfg)
        for theme in active:
            if theme["posted"] is None:
                await self._post_theme(destination, notify, channel, theme, cfg)
                metrics["new"] += 1
            elif any(not s["_posted"] for s in theme["stories"]) and (
                now - theme["posted"] >= float(cfg["update_minutes"]) * 60
            ):
                await self._post_theme_update(destination, notify, channel, theme, cfg)
                metrics["replies"] += 1

    async def _active_themes(self, destination: str, now: float, cfg: dict) -> list[dict]:
        active = await self.store.acall(
            "active_themes", destination, now - float(cfg["active_hours"]) * 3600
        )
        for theme in active:
            themes.annotate(theme["stories"])
        return active

    async def _baseline_counts(self, topics, now, window_hours, baseline_days):
        """Term counts of the weeks before the window; recomputed every 6 hours."""
        key = (tuple(sorted(topics)), window_hours, baseline_days)
        cached = self._theme_baseline.get(key)
        if cached and now - cached[0] < 6 * 3600:
            return cached[1]
        rows = await self.store.acall(
            "theme_baseline", topics, now - baseline_days * 86400, now - window_hours * 3600
        )
        counts = await asyncio.to_thread(
            themes.baseline_counts, (themes.display_title(r) for r in rows)
        )
        self._theme_baseline[key] = (now, counts)
        return counts

    async def _apply_theme_groups(self, destination, groups, cfg, metrics) -> None:
        """Add grouped stories to active themes; create the new themes that qualify."""
        min_stories, min_outlets = int(cfg["min_stories"]), int(cfg["min_outlets"])
        created = await self.store.acall("themes_created_since", destination, time.time() - 86400)
        for group in groups:
            stories = group["stories"]
            if group["theme"] is not None:
                metrics["assigned"] += await self.store.acall(
                    "add_theme_stories", destination, group["theme"]["id"], stories
                )
                continue
            outlets = {s["_outlet"] for s in stories}
            if len(stories) < min_stories or len(outlets) < min_outlets:
                metrics["skipped"] += 1
                continue
            if created >= int(cfg["max_new_per_day"]):
                logger.info("Theme %r waits: %d new themes today", group["name"], created)
                metrics["skipped"] += 1
                continue
            created += 1
            await self.store.acall("create_theme", destination, group["name"], stories)
            metrics["assigned"] += len(stories)

    async def _theme_texts(self, stories: list[dict], limit: int) -> list[dict]:
        """Up to *limit* stories from different outlets to brief the model with.

        Stories with a direct link come first, with their full text: an
        aggregator's link can't be fetched, leaving only its feed excerpt.
        Measured: a briefing from one full text and five excerpts drifted into
        an unrelated story; from six full texts it stayed on topic.
        """
        direct = themes.coverage([s for s in stories if not themes.aggregated(s)], limit)
        picked = direct + themes.coverage(
            [s for s in stories if themes.aggregated(s)], limit - len(direct)
        )
        for story in picked:
            if story.get("body") or themes.aggregated(story):
                continue
            try:
                await self.prepare(
                    story, self.source_config.get(story.get("source_url", "")), [], []
                )
            except Exception as exc:
                logger.debug("Theme story %s: no full text: %s", story["id"][:12], exc)
        return picked

    def _clock(self, ts: float) -> str:
        """*ts* as "Thu 14:05" in the digest timezone, for theme posts."""
        try:
            zone = ZoneInfo(str(self.settings.get("timezone", "UTC")))
        except Exception:
            zone = ZoneInfo("UTC")
        return datetime.fromtimestamp(ts, zone).strftime("%a %H:%M")

    def _theme_card(self, theme: dict, overview: str | None, cfg: dict) -> dict:
        """The parent post's content: name, overview, counts and its links."""
        stories = theme["stories"]
        first = min(
            (float(s.get("published_ts") or s.get("collected") or time.time()) for s in stories),
            default=time.time(),
        )
        shown = themes.coverage(stories, int(cfg["max_links"]))
        return {
            "theme": {
                "name": theme["name"],
                "overview": overview or "",
                "stories": len(stories),
                "outlets": len({s["_outlet"] for s in stories}),
                "since": self._clock(first),
            },
            "items": [themes.link_item(s) for s in shown],
            "more": max(0, len(stories) - len(shown)),
        }

    async def _post_theme(self, destination, notify, channel, theme, cfg) -> None:
        """Post a new theme: overview from up to six outlets' text, then its links."""
        overview = None
        sources = await self._theme_texts(theme["stories"], 6)
        try:
            briefing = await self.summarizer.summarize_theme(theme["name"], sources)
            overview = briefing["overview"]
        except Exception as exc:
            # Still worth posting (quota gone included): the links are the
            # point, and its stories are already reserved for it.
            logger.warning("Theme %r posts without an overview: %s", theme["name"], exc)
        card = self._theme_card(theme, overview, cfg)
        meta = {
            "theme": "card",
            "theme_id": theme["id"],
            "articles": [s["id"] for s in theme["stories"]],
            "seed_votes": False,
        }
        body = self._theme_body(channel, notify, card, meta)
        await self.store.acall(
            "enqueue_theme",
            destination,
            THEMES_TOPIC,
            body,
            theme["id"],
            theme["stories"],
            card,
            overview or "",
        )
        logger.info(
            "Theme %r posted: %d stories, %d outlets",
            theme["name"],
            card["theme"]["stories"],
            card["theme"]["outlets"],
        )

    async def _post_theme_update(self, destination, notify, channel, theme, cfg) -> None:
        """Reply in the theme's thread with its new coverage; refresh the parent's counts."""
        new = [s for s in theme["stories"] if not s["_posted"]]
        update = None
        minimum = int(cfg["update_summary_min"])
        if minimum and len(new) >= minimum:
            sources = await self._theme_texts(new, 4)
            try:
                briefing = await self.summarizer.summarize_theme(
                    theme["name"], sources, previous=theme.get("overview") or None
                )
                update = briefing["overview"]
            except Exception as exc:
                logger.info("Theme %r update without a summary: %s", theme["name"], exc)
        shown = themes.coverage(new, int(cfg["max_links"]))
        reply = {
            "theme": {"name": theme["name"], "update": update or "", "new": len(new)},
            "items": [themes.link_item(s) for s in shown],
            "more": max(0, len(new) - len(shown)),
        }
        # The parent keeps its own links; only its counts move on.
        fresh = self._theme_card(theme, theme.get("overview"), cfg)
        parent = dict(theme.get("card") or fresh)
        parent["theme"] = {
            **parent["theme"],
            "stories": fresh["theme"]["stories"],
            "outlets": fresh["theme"]["outlets"],
            "updated": self._clock(time.time()),
        }
        parent["more"] = max(0, fresh["theme"]["stories"] - len(parent["items"]))
        meta = {
            "theme": "reply",
            "theme_id": theme["id"],
            "articles": [s["id"] for s in new],
            "seed_votes": False,
        }
        body = self._theme_body(channel, notify, reply, meta)
        parent_meta = {"theme": "card", "theme_id": theme["id"], "seed_votes": False}
        body["parent"] = {"summary": json.dumps(parent), "meta": parent_meta}
        await self.store.acall(
            "enqueue_theme", destination, THEMES_TOPIC, body, theme["id"], new, parent
        )

    @staticmethod
    def _theme_body(channel, notify, content: dict, meta: dict) -> dict:
        body = {"channel": channel, "summary": json.dumps(content), "meta": meta}
        owner = getattr(notify, "__self__", None)
        if owner is not None and hasattr(owner, "digest_payloads"):
            body["payloads"] = owner.digest_payloads(THEMES_TOPIC, body["summary"], meta)
        return body

    async def _shared(self, method: str, *args, **kwargs):
        """``store.acall``, loaded once per urgent pass (see ``_pass_cache``)."""
        if self._pass_cache is None:
            return await self.store.acall(method, *args, **kwargs)
        key = (method, args, tuple(sorted(kwargs.items())))
        if key not in self._pass_cache:
            self._pass_cache[key] = await self.store.acall(method, *args, **kwargs)
        return self._pass_cache[key]

    async def _start_run(
        self,
        topic,
        top_n,
        override_channel,
        progress,
        urgent,
        alert_terms,
        channel,
    ) -> Run | None:
        """Everything a run's stages share: destinations, reservations, profile, candidates."""
        urgent_route = channel is not None
        started = time.time()
        if urgent_route:
            destinations = self.destinations({**topic, "digest_channel": channel})
        else:
            destinations = self.destinations(topic, override_channel)
        if not destinations:
            return None
        # A revised version of a page posted within this window isn't re-posted.
        repost_hours = float(
            topic.get("repost_window_hours", self.settings.get("repost_window_hours", 24))
        )
        # A story already sent to the urgent channel isn't repeated by digests,
        # nor by a watch topic's own alerts.
        urgent_seen = []
        route = self.settings.get("urgent") or {}
        own = {d for d, _, _ in destinations}
        other_watch_destinations = {}
        watch_alerts = urgent and bool(topic.get("watch_mode"))
        if watch_alerts:
            other_topic = topic if urgent_route else {"digest_channel": route.get("channel")}
            if other_topic.get("digest_channel") or urgent_route:
                other_watch_destinations = {
                    notify: dest
                    for dest, notify, _ in self.destinations(other_topic)
                    if dest not in own
                }
        elif not urgent and route.get("channel"):
            for dest, _, _ in self.destinations({"digest_channel": route["channel"]}):
                if dest not in own:
                    urgent_seen.append(await self._shared("reservations", dest, repost_hours))
        include, exclude = self.keywords.get(topic["name"])
        sources_by_url = {
            **self.source_config,
            **{s["url"]: s for s in topic.get("sources", []) if s.get("url")},
        }
        profile = {**self.profile, **topic.get("profile", {})}
        key_parts: list = [profile, include, exclude]
        if topic.get("filter"):
            key_parts.append(topic["filter"])  # a new filter reconsiders rejections
        if (
            not urgent
            and not topic.get("watch_mode")
            and bool(topic.get("selective", self.settings.get("selective", False)))
        ):
            min_imp = int(topic.get("min_importance", self.settings.get("min_importance", 4)))
            key_parts.append(f"selective-v3-imp{min_imp}")
        profile_key = fingerprint(key_parts)
        max_age_days = float(
            topic.get("max_article_age_days", self.settings.get("max_article_age_days", 8))
        )
        if urgent_route:
            # Only new stories can be urgent (see stages.urgent_fresh).
            max_age_days = min(max_age_days, urgent_max_age_seconds(self.settings) / 86400)
        candidates = await self.store.acall(
            "candidates", topic["name"], profile_key, max_age_days=max_age_days
        )
        # Safe to snapshot: _publish_lock serialises every enqueue.
        reservations = {
            dest: await self._shared("reservations", dest, repost_hours)
            for dest, _, _ in destinations
        }
        # A successful outbox reservation suppresses the other watch route
        # for that notifier only. Invalid or unavailable destinations can fall back.
        for dest, notify, _ in destinations:
            if notify in other_watch_destinations:
                other_ids, other_recent = await self._shared(
                    "reservations", other_watch_destinations[notify], repost_hours
                )
                ids, recent = reservations[dest]
                reservations[dest] = (ids | other_ids, recent + other_recent)
        headline_reservations = {
            dest: await self._shared("reservations", dest, repost_hours, include_headlines=True)
            for dest, _, _ in destinations
        }
        run = Run(
            pipeline=self,
            topic=topic,
            top_n=top_n,
            progress=progress,
            urgent=urgent,
            urgent_route=urgent_route,
            alert_terms=alert_terms,
            started=started,
            metrics={
                "candidates": len(candidates),
                "rejected": 0,
                "deduplicated": 0,
                "summaries": 0,
                "cached": 0,
                "failed": 0,
                "queued": 0,
            },
            destinations=destinations,
            reservations=reservations,
            headline_reservations=headline_reservations,
            urgent_seen=urgent_seen,
            include=include,
            exclude=exclude,
            profile=profile,
            threshold=float(profile.get("minimum_score", 2.5)),
            profile_key=profile_key,
            feedback=await self._shared("feedback_weights"),
            sources_by_url=sources_by_url,
            candidates=candidates,
        )
        embed_key = getattr(self.summarizer, "embedding_key", None)
        if embed_key and hasattr(self.store, "embeddings"):
            recent_ids = list(
                {
                    other["id"]
                    for _, recent in [
                        *reservations.values(),
                        *headline_reservations.values(),
                        *urgent_seen,
                    ]
                    for other in recent
                    if other.get("id")
                }
            )
            all_ids = [c["id"] for c in candidates] + recent_ids
            if all_ids:
                all_vecs = await self.store.acall("embeddings", all_ids, embed_key)
                run.cand_vecs = {
                    c["id"]: all_vecs[c["id"]] for c in candidates if c["id"] in all_vecs
                }
                run.recent_vecs = {rid: all_vecs[rid] for rid in recent_ids if rid in all_vecs}
            if hasattr(self.store, "feedback_embeddings"):
                run.liked_vecs, run.disliked_vecs = await self._shared(
                    "feedback_embeddings", embed_key
                )
        return run

    def post_mode(self, topic: dict) -> str:
        """``combined`` (all stories in one post) or ``individual`` (one post each)."""
        mode = topic.get("post_mode", self.settings.get("post_mode", "combined"))
        return "individual" if str(mode).strip().lower() == "individual" else "combined"

    def _digest_body(
        self,
        channel,
        articles: list[dict],
        extras: list[dict],
        urgent: bool,
        urgent_route: bool,
        single: bool = False,
        icon: str = "",
    ) -> dict:
        """One outbox message: *articles* numbered in order, *extras* as headline links."""
        cards = [a["card"] for a in articles]
        meta: dict = {
            "top_stories_count": len(cards),
            "compact": True,
            # The message's stories, numbered in this order for rating reactions.
            "combined": True,
            "single": single,
            "bare": urgent,
            "urgent_route": urgent_route,
            "preserve_order": True,
            "articles": [a["id"] for a in articles],
            "seed_votes": bool(self.settings.get("seed_vote_reactions", True)),
            "images": list(
                dict.fromkeys(a["source_image_url"] for a in articles if a.get("source_image_url"))
            ),
        }
        if icon:
            meta["icon"] = icon
        return {
            "channel": channel,
            "summary": json.dumps(
                {
                    "overview": f"{len(cards)} stories selected for your interests.",
                    "items": cards,
                    "more": [
                        {"headline": clean_title(a["title"])[:160], "url": a["link"]}
                        for a in extras
                    ],
                }
            ),
            "meta": meta,
        }

    async def route(self, topics: list[dict]) -> dict:
        """Offer recent stories from every source to every routed topic.

        Clear keyword matches are linked straight away. Stories with room for
        more topics are looked at again at most every ``interval_minutes``:
        embeddings compare each with the topic descriptions (close matches
        route, clear misses stop), then the uncertain rest go to the model in
        batches. Both stages have rolling daily call caps, and either can run
        in ``shadow`` mode, which records and logs what it would have routed
        without acting. Undecided stories age out after ``max_age_hours``.
        """
        cfg = routing_settings(self.settings)
        targets = routed_topics(topics)
        metrics = {
            "considered": 0,
            "keyword": 0,
            "embedding": 0,
            "ai": 0,
            "shadow": 0,
            "calls": 0,
            "embed_calls": 0,
        }
        if not cfg["enabled"] or not targets:
            return metrics
        max_topics = max(1, int(cfg["max_topics_per_story"]))
        ai_mode = str(cfg["ai"]).strip().lower()
        keyword_mode = str(cfg["keywords"]).strip().lower()
        embed_mode = str(cfg["embeddings"]).strip().lower()
        uses_models = ai_mode in ("shadow", "on") or embed_mode in ("shadow", "on")
        since = time.time() - float(cfg["max_age_hours"]) * 3600
        articles = await self.store.acall("route_candidates", since)
        # Every story x every topic's keywords: CPU work, kept off the event loop.
        keywords = {topic["name"]: self.keywords.get(topic["name"]) for topic in targets}
        decided, waiting = await asyncio.to_thread(
            self._keyword_routes,
            articles,
            targets,
            keywords,
            max_topics,
            keyword_mode,
            uses_models,
            metrics,
        )
        metrics["keyword"] += await self.store.acall("route_many", decided)
        if waiting and time.monotonic() >= self._next_ai_route:
            self._next_ai_route = time.monotonic() + float(cfg["interval_minutes"]) * 60
            if embed_mode in ("shadow", "on"):
                waiting = await self._route_with_embeddings(
                    waiting, targets, cfg, embed_mode, metrics
                )
                await self._backfill_feedback_embeddings(cfg, metrics)
            if ai_mode in ("shadow", "on"):
                await self._route_with_model(waiting, targets, cfg, ai_mode, metrics)
            else:
                for article in waiting:
                    self._log_shadow(article, [])
                await self.store.acall(
                    "route_many",
                    [
                        (article["id"], article["_picks"], "keywords", self._detail(article))
                        for article in waiting
                    ],
                )
        if any(
            metrics[k] for k in ("keyword", "embedding", "ai", "shadow", "calls", "embed_calls")
        ):
            logger.info(
                "Routing: %s (model calls today %d/%d, embedding calls %d/%d)",
                metrics,
                self._route_budget.used(),
                self._route_budget.per_day,
                self._embed_budget.used(),
                self._embed_budget.per_day,
            )
        return metrics

    def _keyword_routes(
        self,
        articles: list[dict],
        targets: list[dict],
        keywords: dict[str, tuple[list[str], list[str]]],
        max_topics: int,
        keyword_mode: str,
        uses_models: bool,
        metrics: dict,
    ) -> tuple[list[tuple], list[dict]]:
        """Keyword routing for *articles*: the routes to record now, as
        (article, picks, state, detail), and the stories left for the models."""
        decided: list[tuple] = []
        waiting: list[dict] = []
        for article in articles:
            source = self.source_config.get(article.get("source_url", ""), {})
            # share_when: only stories whose facts meet it are offered (e.g.
            # Australian leak listings); otherwise share: false keeps them all out.
            if "share_when" in source:
                shared = facts_match(article, source.get("share_when"))
            else:
                shared = source.get("share") is not False
            if not shared:
                decided.append((article["id"], [], "unshared", None))
                continue
            metrics["considered"] += 1
            linked = set(article.get("linked") or [])
            clear: list[tuple[float, str]] = []
            choices: list[str] = []
            for topic in targets:
                name = topic["name"]
                if name in linked:
                    continue
                include, exclude = keywords[name]
                profile = {**self.profile, **topic.get("profile", {})}
                if vetoed(article, [*exclude, *profile.get("exclude", [])]):
                    continue
                score = keyword_score(article, include)
                if include and score >= float(profile.get("minimum_score", 2.5)):
                    clear.append((score, name))
                else:
                    choices.append(name)
            clear.sort(reverse=True)
            matched = [(name, f"keyword match ({score:g})") for score, name in clear[:max_topics]]
            if keyword_mode == "on":
                picks = matched
            else:
                # Shadow or off: keyword matches only inform; later stages decide.
                picks = []
                choices = [name for _, name in clear] + choices
                if keyword_mode == "shadow" and matched:
                    article["_keyword"] = [name for name, _ in matched]
            slots = max_topics - len(picks)
            if slots <= 0 or not choices or not uses_models:
                self._log_shadow(article, None)
                decided.append((article["id"], picks, "keywords", self._detail(article)))
                continue
            # Clear matches don't wait for the models.
            if picks:
                decided.append((article["id"], picks, None, None))
            article.update(_picks=picks, _choices=choices, _slots=slots)
            waiting.append(article)
        return decided, waiting

    @staticmethod
    def _detail(article: dict, ai: list | None = None) -> dict:
        """What the shadow stages would have done, for the routes record."""
        detail: dict = {}
        if ai is not None:
            detail["shadow"] = ai
        if "_embedding" in article:
            detail["embedding"] = article["_embedding"]
        if "_keyword" in article:
            detail["keyword"] = article["_keyword"]
        return detail

    @staticmethod
    def _log_shadow(article: dict, ai: list | None) -> None:
        """Log shadow decisions side by side, so the stages can be compared."""
        embedding: dict = article.get("_embedding") or {}
        shadow_embedding = bool(embedding.get("shadow"))
        would_embed = [t for t, _ in embedding["routed"]] if shadow_embedding else []
        keyword = article.get("_keyword") or []
        if not ai and not would_embed and not keyword:
            return
        parts = []
        if keyword:
            parts.append("keywords → " + ", ".join(keyword))
        if ai is not None:
            parts.append("AI → " + (", ".join(t for t, _ in ai) or "none"))
        if shadow_embedding:
            sims = ", ".join(f"{t} {s:+.2f}" for t, s in embedding["routed"])
            best = embedding.get("best")
            none = f"none (best lead {best:+.2f})" if best is not None else "none (no profiles yet)"
            parts.append(
                "embeddings → "
                + (sims or none)
                + (
                    f"; unsure: {', '.join(embedding['uncertain'])}"
                    if embedding["uncertain"]
                    else ""
                )
            )
        logger.info("Routing (shadow) %r: %s", article["title"][:80], "; ".join(parts))

    async def _backfill_feedback_embeddings(self, cfg: dict, metrics: dict) -> None:
        """Ensure voted stories have stored embeddings even if they bypassed routing."""
        if not hasattr(self.summarizer, "embed_texts") or not hasattr(
            self.store, "feedback_missing_embeddings"
        ):
            return
        key = self.summarizer.embedding_key
        missing = await self.store.acall("feedback_missing_embeddings", key, 50)
        if not missing:
            return
        size = max(1, min(100, int(cfg["embed_batch_size"])))
        for start in range(0, len(missing), size):
            chunk = missing[start : start + size]
            if self._embed_budget.available() < len(chunk):
                return
            self._embed_budget.spend(len(chunk))
            metrics["embed_calls"] += 1
            try:
                new = await self.summarizer.embed_texts([embedding_text(a) for a in chunk])
            except Exception:
                return
            fresh = {a["id"]: v for a, v in zip(chunk, new, strict=True)}
            await self.store.acall("save_embeddings", key, fresh)

    async def _embed_articles(self, articles: list[dict], metrics: dict) -> tuple[dict, bool]:
        """({article id: unit vector}, ok), from the store or new embedding calls.

        ``ok`` is False when the daily cap or an error stopped embedding early;
        stories skipped only by the per-pass limit just wait for the next pass.
        """
        key = self.summarizer.embedding_key
        ids = [a["id"] for a in articles]
        vectors = await self.store.acall("embeddings", ids, key)
        cfg = routing_settings(self.settings)
        size = max(1, min(100, int(cfg["embed_batch_size"])))
        # Newest first (route_candidates' order); the rest wait for a later pass.
        missing = [a for a in articles if a["id"] not in vectors]
        missing = missing[: max(0, int(cfg["max_embed_per_pass"]))]
        for start in range(0, len(missing), size):
            chunk = missing[start : start + size]
            if self._embed_budget.available() < len(chunk):
                logger.info(
                    "Routing: daily embedding cap (%d stories) reached",
                    self._embed_budget.per_day,
                )
                return vectors, False
            self._embed_budget.spend(len(chunk))
            metrics["embed_calls"] += 1
            try:
                new = await self.summarizer.embed_texts([embedding_text(a) for a in chunk])
            except Exception as exc:  # keep what's done; the rest fall back
                logger.warning("Routing embeddings stopped: %s: %s", type(exc).__name__, exc)
                return vectors, False
            fresh = {a["id"]: v for a, v in zip(chunk, new, strict=True)}
            await self.store.acall("save_embeddings", key, fresh)
            vectors.update(fresh)
        return vectors, True

    async def _topic_profiles(self, names: set[str], cfg: dict) -> dict[str, TopicProfile]:
        """Profiles for topics with at least ``min_examples`` embedded stories."""
        key = self.summarizer.embedding_key
        since = time.time() - float(cfg["example_days"]) * 86400
        profiles: dict[str, TopicProfile] = {}
        for name in sorted(names):
            vectors = await self.store.acall("topic_examples", name, key, since)
            if len(vectors) >= int(cfg["min_examples"]):
                profiles[name] = TopicProfile(vectors)
        return profiles

    async def _route_with_embeddings(self, waiting, targets, cfg, mode, metrics) -> list[dict]:
        """Route clear matches, drop clear misses; return stories for the model.

        Each topic is described by its own sources' recent stories (see
        ``routing.TopicProfile``), so routing compares a story with what each
        topic actually carries. In shadow mode every story goes on to the
        model, with what embeddings would have done attached for logging and
        the routes record.
        """
        if not hasattr(self.summarizer, "embed_texts"):
            return waiting
        vectors, ok = await self._embed_articles(waiting, metrics)
        names = {t["name"] for t in targets}
        for article in waiting:
            names.update(t for t in article.get("linked") or [] if not t.startswith("_"))
        profiles = await self._topic_profiles(names, cfg)
        margin_route = float(cfg["margin_route"])
        margin_uncertain = float(cfg["margin_uncertain"])
        remaining: list[dict] = []
        leads: list[float] = []
        for article in waiting:
            vector = vectors.get(article["id"])
            if vector is None:
                if not ok:
                    remaining.append(article)  # cap or error: the model decides
                metrics["deferred"] = metrics.get("deferred", 0) + (1 if ok else 0)
                continue
            home = [t for t in article.get("linked") or [] if t in profiles]
            routed, uncertain, best_lead = embedding_decision(
                vector,
                article["_choices"],
                home,
                profiles,
                article["_slots"],
                margin_route,
                margin_uncertain,
            )
            if best_lead is not None:
                leads.append(best_lead)
            article["_embedding"] = {
                "routed": [[name, round(lead, 3)] for name, lead in routed],
                "uncertain": uncertain,
                "best": round(best_lead, 3) if best_lead is not None else None,
                "shadow": mode != "on",
            }
            if mode == "on":
                extra = [(name, f"embedding match (+{lead:.2f})") for name, lead in routed]
                if extra or not uncertain:
                    metrics["embedding"] += await self.store.acall(
                        "route",
                        article["id"],
                        article["_picks"] + extra,
                        "embedding",
                        self._detail(article),
                    )
                    continue
                article["_choices"] = uncertain
            remaining.append(article)
        if vectors:
            leads.sort()
            spread = (
                f"best lead p50 {leads[len(leads) // 2]:+.2f}, p90 "
                f"{leads[int(len(leads) * 0.9)]:+.2f}, max {leads[-1]:+.2f}"
                if leads
                else "no leads yet"
            )
            logger.info(
                "Routing embeddings: %d stories; %d/%d topics have enough examples (%s); %s",
                len([a for a in waiting if a["id"] in vectors]),
                len(profiles),
                len(names),
                ", ".join(f"{n} {p.count}" for n, p in profiles.items()) or "none",
                spread,
            )
        return remaining

    async def _route_with_model(self, waiting, targets, cfg, mode, metrics) -> None:
        topics = [
            {"name": t["name"], "description": str(t["description"]).strip()[:300]} for t in targets
        ]
        size = max(1, int(cfg["ai_batch_size"]))
        for start in range(0, len(waiting), size):
            if self._route_budget.available() <= 0:
                logger.info(
                    "Routing: daily model cap (%d) reached; %d stories keyword-only",
                    self._route_budget.per_day,
                    len(waiting) - start,
                )
                return
            chunk = waiting[start : start + size]
            self._route_budget.spend()
            metrics["calls"] += 1
            try:
                verdicts = await self.summarizer.route_batch(chunk, topics)
            except ValueError as exc:
                logger.warning("Routing reply rejected: %s", exc)
                continue
            except Exception as exc:  # quota gone or model down: try next interval
                logger.warning("Routing paused: %s: %s", type(exc).__name__, exc)
                return
            for article in chunk:
                verdict = verdicts.get(article["id"])
                if verdict is None:
                    continue  # left undecided; looked at again next interval
                chosen, reason = verdict
                extra = [(t, f"AI: {reason}") for t in chosen if t in article["_choices"]]
                extra = extra[: article["_slots"]]
                if mode == "on":
                    self._log_shadow(article, None)
                    metrics["ai"] += await self.store.acall(
                        "route",
                        article["id"],
                        article["_picks"] + extra,
                        "ai",
                        self._detail(article),
                    )
                else:
                    metrics["shadow"] += len(extra)
                    self._log_shadow(article, extra)
                    await self.store.acall(
                        "route",
                        article["id"],
                        article["_picks"],
                        "shadow",
                        self._detail(article, extra),
                    )

    def _record_message(self, platform: str, message: str, meta: dict, index: int) -> None:
        articles = meta.get("articles") or []
        try:
            if meta.get("theme_id"):
                if index != 0:
                    return
                if meta.get("theme") == "card":
                    # Replies thread under it; questions in its thread draw on its stories.
                    self.store.set_theme_message(meta["theme_id"], platform, message)
                    self.store.record_stories(platform, message, articles)
                else:
                    parent = self.store.theme_message(meta["theme_id"], platform)
                    if parent:
                        self.store.extend_message_stories(platform, parent, articles)
                return
            if meta.get("single"):
                if articles:
                    self.store.record_message(platform, message, articles[0])
            elif meta.get("combined"):
                if index == 0 and articles:
                    if hasattr(self.store, "record_stories"):
                        self.store.record_stories(platform, message, articles)
                    else:
                        for position, article in enumerate(articles, 1):
                            self.store.record_story(platform, message, position, article)
            elif index < len(articles):
                self.store.record_message(platform, message, articles[index])
        except Exception as exc:  # never fail (and so re-post) a delivered message
            logger.warning("Could not record story message %s: %s", message, exc)

    async def flush(self, force=False, allowed=None):
        async with self._delivery_lock:
            failed_destinations: set[str] = set()
            for row in await self.store.acall("pending", force=force):
                if (
                    allowed is not None
                    and row["topic"] not in self.always_deliver
                    and not allowed()
                ):
                    continue
                if row["destination"] in failed_destinations:
                    continue
                platform = row["destination"].split(":", 1)[0]
                notify = None
                for index, candidate in enumerate(self.notifiers):
                    owner = getattr(candidate, "__self__", None)
                    name = getattr(owner, "platform_name", f"notifier-{index}")
                    if name == platform:
                        notify = candidate
                        break
                if notify is None:
                    continue  # retain pending rows when a platform is temporarily disabled
                body = json.loads(row["body"])

                async def _ack_async(offset, key=row["id"]):
                    await self.store.acall("acknowledge", key, offset)

                async def _sent_async(index, message, platform=platform, raw_meta=body["meta"]):
                    await asyncio.to_thread(
                        self._record_message, platform, message, raw_meta, index
                    )

                meta = body["meta"] | {
                    "_delivery_id": row["id"],
                    "_offset": row["offset"],
                    "_ack": lambda offset, key=row["id"]: self.store.acknowledge(key, offset),
                    "_ack_async": _ack_async,
                    "_sent": lambda index, message, platform=platform, meta=body["meta"]: (
                        self._record_message(platform, message, meta, index)
                    ),
                    "_sent_async": _sent_async,
                }
                if "payloads" in body:
                    meta["_payloads"] = body["payloads"]
                if body["meta"].get("theme") == "reply":
                    # Resolved now, not at enqueue: the parent may have been
                    # posted earlier in this same flush. Without it the reply
                    # posts on its own (it names its theme).
                    parent = await self.store.acall(
                        "theme_message", body["meta"]["theme_id"], platform
                    )
                    if parent:
                        meta["_thread"] = parent
                        meta["_parent"] = body.get("parent")
                try:
                    await notify(row["topic"], body["summary"], channel=body["channel"], meta=meta)
                    await self.store.acall("delivered", row["id"])
                except Exception as exc:
                    await self.store.acall("failed", row["id"], exc)
                    failed_destinations.add(row["destination"])
                    logger.warning(
                        "Delivery %s remains queued: %s: %s", row["id"], type(exc).__name__, exc
                    )
