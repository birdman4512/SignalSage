"""Article collection, selection, enrichment and durable delivery orchestration."""

import asyncio
import json
import logging
import re
import time

from signalsage.ioc.models import IOC, IOCType
from signalsage.llm.base import LLMRateLimitError

from . import reddit
from .collection import collect_source, fetch_article_text
from .fetcher import _transcribe_audio, clean_title, parse_lookback
from .ranking import (
    contains,
    fingerprint,
    score_article,
    semantic_feedback_bonus,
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
from .store import ArticleStore
from .summarizer import SummaryValidationError, excerpt_summary
from .transcripts import fetch_transcript, select_passages, transcript_url

logger = logging.getLogger(__name__)

# The global urgent route only posts stories published (or first seen) this recently.
URGENT_MAX_AGE_SECONDS = 86400


class TranscriptPending(ValueError):
    """The show's published transcript isn't out yet; retry on a later run."""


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
        self._delivery_lock = asyncio.Lock()
        self._fetch_limit = asyncio.Semaphore(4)
        self._source_cache: dict = {}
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
        reddit.configure(self.settings.get("reddit"))

    async def collect(self, topic: dict) -> int:
        async with self._collection_lock:

            async def fetch(source):
                async with self._fetch_limit:
                    cached = self._source_cache.get(source["url"])
                    if cached and time.monotonic() - cached[0] < 60:
                        return source, cached[1], cached[2], cached[3]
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
        self, article: dict, source: dict | None = None, focus_terms: list[str] | None = None
    ) -> dict:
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
        if published:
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
        enrichment = []
        if self.processor and self.settings.get("enrich_cves", True):
            cves = list(
                dict.fromkeys(
                    re.findall(r"\bCVE-\d{4}-\d{4,}\b", article["title"] + " " + body, re.I)
                )
            )[:3]
            for cve in cves:
                try:
                    results = await self.processor.lookup_ioc(
                        IOC(value=cve.upper(), type=IOCType.CVE, raw=cve)
                    )
                    for result in results:
                        if not result.error:
                            enrichment.append(
                                {
                                    "indicator": cve.upper(),
                                    "provider": result.provider,
                                    "summary": result.summary,
                                    "details": result.details,
                                    "report_url": result.report_url,
                                }
                            )
                except Exception:
                    logger.exception("Article CVE enrichment failed for %s", cve)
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
        """Select, summarize and queue *topic*'s best stories.

        ``urgent`` keeps only stories matching an alert term (``alert_terms``,
        else the topic's ``alert_keywords``). ``channel`` forces the destination,
        which the global urgent route uses to post any topic's alerts to one
        channel; those runs are marked so they can be counted and deduplicated.
        """
        urgent_route = channel is not None
        async with self._publish_lock:
            started = time.time()
            metrics: dict = {
                "candidates": 0,
                "rejected": 0,
                "deduplicated": 0,
                "summaries": 0,
                "cached": 0,
                "failed": 0,
                "queued": 0,
            }
            if urgent_route:
                destinations = self.destinations({**topic, "digest_channel": channel})
            else:
                destinations = self.destinations(topic, override_channel)
            if not destinations:
                return
            # A revised version of a page posted within this window isn't re-posted.
            repost_hours = float(self.settings.get("repost_window_hours", 24))
            # A story already sent to the urgent channel isn't repeated by digests.
            urgent_seen = []
            if not urgent:
                route_channel = (self.settings.get("urgent") or {}).get("channel")
                if route_channel:
                    for dest, _, _ in self.destinations({"digest_channel": route_channel}):
                        if dest not in {d for d, _, _ in destinations}:
                            urgent_seen.append(
                                await self.store.acall("reservations", dest, repost_hours)
                            )
            include, exclude = self.keywords.get(topic["name"])
            sources_by_url = {
                **self.source_config,
                **{s["url"]: s for s in topic.get("sources", []) if s.get("url")},
            }
            profile = {**self.profile, **topic.get("profile", {})}
            threshold = float(profile.get("minimum_score", 2.5))
            feedback = await self.store.acall("feedback_weights")
            profile_key = fingerprint([profile, include, exclude])
            candidates = await self.store.acall(
                "candidates",
                topic["name"],
                profile_key,
                max_age_days=float(self.settings.get("max_article_age_days", 8)),
            )
            metrics["candidates"] = len(candidates)
            # Safe to snapshot: _publish_lock serialises every enqueue.
            reservations = {
                dest: await self.store.acall("reservations", dest, repost_hours)
                for dest, _, _ in destinations
            }
            embed_key = getattr(self.summarizer, "embedding_key", None)
            cand_vecs: dict[str, list[float]] = {}
            recent_vecs: dict[str, list[float]] = {}
            liked_vecs: list[list[float]] = []
            disliked_vecs: list[list[float]] = []
            if embed_key and hasattr(self.store, "embeddings"):
                recent_ids = list(
                    {
                        other["id"]
                        for _, recent in [*reservations.values(), *urgent_seen]
                        for other in recent
                        if other.get("id")
                    }
                )
                all_ids = [c["id"] for c in candidates] + recent_ids
                if all_ids:
                    all_vecs = await self.store.acall("embeddings", all_ids, embed_key)
                    cand_vecs = {
                        c["id"]: all_vecs[c["id"]] for c in candidates if c["id"] in all_vecs
                    }
                    recent_vecs = {rid: all_vecs[rid] for rid in recent_ids if rid in all_vecs}
                if hasattr(self.store, "feedback_embeddings"):
                    liked_vecs, disliked_vecs = await self.store.acall(
                        "feedback_embeddings", embed_key
                    )
            ranked = []
            for article in candidates:
                art_vec = cand_vecs.get(article["id"])
                if all(
                    self.store.reserved(reservations[dest], article, art_vec, recent_vecs)
                    for dest in reservations
                ) or any(
                    self.store.reserved(seen, article, art_vec, recent_vecs) for seen in urgent_seen
                ):
                    metrics["deduplicated"] += 1
                    continue
                sem_bonus, sem_reason = semantic_feedback_bonus(art_vec, liked_vecs, disliked_vecs)
                score, reasons, veto = score_article(
                    article,
                    profile,
                    include,
                    exclude,
                    feedback,
                    open_topic=not include,
                    semantic_bonus=sem_bonus,
                    semantic_reason=sem_reason,
                )
                if article.get("routed") and not veto and score < threshold:
                    # Routing already judged it relevant here; don't ask again.
                    score = threshold
                    reasons.append(f"Routed: {article['routed']}")
                if veto or score <= 0:
                    await self.store.acall(
                        "decision",
                        topic["name"],
                        article["id"],
                        profile_key,
                        "rejected",
                        score,
                        reasons,
                    )
                    metrics["rejected"] += 1
                    continue
                if urgent:
                    terms = alert_terms if alert_terms is not None else topic.get("alert_keywords")
                    text = article["title"] + " " + article.get("summary", "")
                    if not terms or not any(contains(text, term) for term in terms):
                        continue
                    # Urgent means new: older matches wait for the normal digest.
                    when = article.get("published_ts") or article.get("collected") or started
                    if urgent_route and when < started - URGENT_MAX_AGE_SECONDS:
                        continue
                article.update(relevance_score=score, reasons=reasons)
                ranked.append(article)
            ranked.sort(
                key=lambda a: (a["relevance_score"], a.get("published_ts") or 0), reverse=True
            )
            clustered: list[dict] = []
            for article in ranked:
                vec_a = cand_vecs.get(article["id"])
                rep = next(
                    (
                        existing
                        for existing in clustered
                        if similar_story(article, existing, vec_a, cand_vecs.get(existing["id"]))
                    ),
                    None,
                )
                if rep is not None:
                    metrics["deduplicated"] += 1
                    src = str(article.get("source_name") or "").strip()
                    others = rep.setdefault("other_sources", [])
                    if src and src != rep.get("source_name") and src not in others:
                        others.append(src)
                        base = rep.setdefault("_base_score", rep["relevance_score"])
                        rep["relevance_score"] = base + min(1.5, 0.5 * len(others))
                        rep["reasons"] = [
                            r for r in rep["reasons"] if not r.startswith("Covered by ")
                        ]
                        rep["reasons"].append(f"Covered by {len(others) + 1} sources")
                else:
                    clustered.append(article)
            clustered.sort(
                key=lambda a: (a["relevance_score"], a.get("published_ts") or 0), reverse=True
            )
            selected: list[dict] = []
            tried: set[str] = set()
            # Bound model work even when a feed or first-install backlog is large:
            # at most top_n * 2 distinct stories are considered per run, with a
            # soft per-source diversity cap that backfills if needed.
            max_per_source = max(
                0, int(topic.get("max_per_source", self.settings.get("max_per_source", 2)))
            )
            window: list[dict] = []
            deferred_source: list[dict] = []
            source_counts: dict[str, int] = {}
            for article in clustered:
                if len(window) >= top_n * 2:
                    break
                if time.monotonic() < self._generation_retry.get(article["id"], 0):
                    continue
                src_key = str(article.get("source_url") or article.get("source_name") or "").strip()
                if (
                    max_per_source > 0
                    and src_key
                    and source_counts.get(src_key, 0) >= max_per_source
                ):
                    deferred_source.append(article)
                    continue
                window.append(article)
                if src_key:
                    source_counts[src_key] = source_counts.get(src_key, 0) + 1
            for article in deferred_source:
                if len(window) >= top_n * 2:
                    break
                window.append(article)
            borderline = [a for a in window if a["relevance_score"] < threshold]
            verdicts: dict = {}
            if borderline:
                judge_profile = {**profile, "keywords": include, "topic_name": topic["name"]}
                if topic.get("description"):
                    judge_profile["topic_description"] = str(topic["description"]).strip()
                if hasattr(self.store, "recent_feedback_headlines"):
                    liked_ex, disliked_ex = await self.store.acall("recent_feedback_headlines", 8)
                    if liked_ex:
                        judge_profile["liked_examples"] = liked_ex
                    if disliked_ex:
                        judge_profile["disliked_examples"] = disliked_ex
                verdicts = await self._judge_all(borderline, judge_profile)
            awaiting: list[dict] = []  # selected, still needing a model summary
            cache_key = self.summarizer.cache_key
            for article in window:
                if len(selected) >= top_n:
                    break
                tried.add(article["id"])
                try:
                    if article["relevance_score"] < threshold:
                        verdict = verdicts.get(article["id"]) or ValueError("No relevance verdict")
                        if isinstance(verdict, Exception):
                            raise verdict
                        relevant, reason = verdict
                        if not relevant:
                            await self.store.acall(
                                "decision",
                                topic["name"],
                                article["id"],
                                profile_key,
                                "rejected",
                                article["relevance_score"],
                                [reason],
                            )
                            metrics["rejected"] += 1
                            continue
                        article["reasons"].append(reason)
                    await self.store.acall(
                        "decision",
                        topic["name"],
                        article["id"],
                        profile_key,
                        "selected",
                        article["relevance_score"],
                        article["reasons"],
                    )
                    article = await self.prepare(
                        article, sources_by_url.get(article.get("source_url", "")), include
                    )
                    if article.get("cached_summary") and article.get("summary_key") == cache_key:
                        article["card"] = self._card(article, json.loads(article["cached_summary"]))
                        metrics["cached"] += 1
                    else:
                        awaiting.append(article)
                    selected.append(article)
                except TranscriptPending as exc:
                    metrics["deferred"] = metrics.get("deferred", 0) + 1
                    logger.info("Article %s deferred: %s", article["id"][:12], exc)
                except Exception as exc:
                    metrics["failed"] += 1
                    self._generation_retry[article["id"]] = time.monotonic() + 300
                    logger.warning("Article %s remains pending: %s", article["id"][:12], exc)
            if awaiting:
                if progress:
                    titles = "; ".join(a["title"][:60] for a in awaiting[:3])
                    await progress(f"Summarizing {len(awaiting)}: {titles}")
                results = await self._summarize_all(awaiting, profile, include)
                for article in awaiting:
                    result = results.get(article["id"]) or RuntimeError("No summary produced")
                    try:
                        if isinstance(result, SummaryValidationError):
                            # At temperature 0 a retry fails identically, so post a
                            # verbatim excerpt instead. It's cached under this
                            # model/prompt key; a model change gets a fresh attempt.
                            logger.info("Article %s: %s; quoting it", article["id"][:12], result)
                            summary = excerpt_summary(article)
                            metrics["quoted"] = metrics.get("quoted", 0) + 1
                        elif isinstance(result, LLMRateLimitError):
                            # Out of model quota: post the story as a quoted excerpt
                            # now rather than holding it. Not cached, so a later
                            # selection under a fresh quota can still summarise it.
                            logger.warning("Article %s: %s; quoting it", article["id"][:12], result)
                            article["card"] = self._card(article, excerpt_summary(article))
                            metrics["quoted"] = metrics.get("quoted", 0) + 1
                            continue
                        elif isinstance(result, Exception):
                            raise result
                        else:
                            summary = result
                            metrics["summaries"] += 1
                        await self.store.acall(
                            "cache_summary", article["id"], cache_key, json.dumps(summary)
                        )
                        article["card"] = self._card(article, summary)
                    except Exception as exc:
                        metrics["failed"] += 1
                        self._generation_retry[article["id"]] = time.monotonic() + 300
                        selected.remove(article)
                        logger.warning("Article %s remains pending: %s", article["id"][:12], exc)
            # The next-best confident matches ride along as headline-only links:
            # no model work, and once shown they count as delivered.
            headline_count = (
                0
                if urgent
                else int(topic.get("headline_count", self.settings.get("headline_count", 5)))
            )
            headlines: list[dict] = []
            for article in clustered:
                if len(headlines) >= headline_count:
                    break
                vec_a = cand_vecs.get(article["id"])
                if (
                    article["id"] in tried
                    or article["relevance_score"] < threshold
                    or any(
                        similar_story(article, other, vec_a, cand_vecs.get(other["id"]))
                        for other in selected + headlines
                    )
                ):
                    continue
                headlines.append(article)
            individual = self.post_mode(topic) == "individual"
            for destination, notify, channel in destinations:
                articles = [
                    a
                    for a in selected
                    if not self.store.reserved(
                        reservations[destination], a, cand_vecs.get(a["id"]), recent_vecs
                    )
                ]
                if not articles:
                    continue
                extras = [
                    a
                    for a in headlines
                    if not self.store.reserved(
                        reservations[destination], a, cand_vecs.get(a["id"]), recent_vecs
                    )
                ]
                # "combined": every story in one message. "individual": one message
                # per story, with the headline-only extras on the last one.
                groups = [[a] for a in articles] if individual else [articles]
                for number, group in enumerate(groups, 1):
                    group_extras = extras if number == len(groups) else []
                    body = self._digest_body(
                        channel,
                        group,
                        group_extras,
                        urgent,
                        urgent_route,
                        single=individual,
                        icon=str(topic.get("icon") or ""),
                    )
                    owner = getattr(notify, "__self__", None)
                    if owner is not None and hasattr(owner, "digest_payloads"):
                        body["payloads"] = owner.digest_payloads(
                            topic["name"], body["summary"], body["meta"]
                        )
                    await self.store.acall(
                        "enqueue", destination, topic["name"], body, group + group_extras
                    )
                metrics["queued"] += len(articles)
                metrics["headlines"] = len(extras)
            metrics["seconds"] = round(time.time() - started, 3)
            if urgent_route and not metrics["queued"]:
                # Runs every collection for every topic: only alerts are news.
                logger.debug("Urgent check %s: %s", topic["name"], metrics)
            else:
                await self.store.acall("record_run", topic["name"], started, metrics)
                logger.info("Digest run %s: %s", topic["name"], metrics)
        await self.flush(allowed=delivery_allowed)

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
        waiting: list[dict] = []
        for article in articles:
            source = self.source_config.get(article.get("source_url", ""), {})
            if source.get("share") is False:
                await self.store.acall("route", article["id"], [], "unshared")
                continue
            metrics["considered"] += 1
            linked = set(article.get("linked") or [])
            clear: list[tuple[float, str]] = []
            choices: list[str] = []
            for topic in targets:
                name = topic["name"]
                if name in linked:
                    continue
                include, exclude = self.keywords.get(name)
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
                metrics["keyword"] += await self.store.acall(
                    "route", article["id"], picks, "keywords", self._detail(article)
                )
                continue
            # Clear matches don't wait for the models.
            if picks:
                metrics["keyword"] += await self.store.acall("route", article["id"], picks, None)
            article.update(_picks=picks, _choices=choices, _slots=slots)
            waiting.append(article)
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
                        "route", article["id"], article["_picks"], "keywords", self._detail(article)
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
                try:
                    await notify(row["topic"], body["summary"], channel=body["channel"], meta=meta)
                    await self.store.acall("delivered", row["id"])
                except Exception as exc:
                    await self.store.acall("failed", row["id"], exc)
                    failed_destinations.add(row["destination"])
                    logger.warning(
                        "Delivery %s remains queued: %s: %s", row["id"], type(exc).__name__, exc
                    )
