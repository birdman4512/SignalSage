"""APScheduler-based digest scheduler — one job registered per topic."""

import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime
from datetime import time as dtime
from zoneinfo import ZoneInfo

from apscheduler.events import EVENT_JOB_ERROR, EVENT_JOB_EXECUTED
from apscheduler.executors.asyncio import AsyncIOExecutor
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from signalsage.digest.pipeline import DigestPipeline
from signalsage.digest.routing import SHARED_TOPIC
from signalsage.digest.stages import alert_min_affected
from signalsage.digest.store import ArticleStore
from signalsage.digest.themes import theme_settings
from signalsage.digest.watch import WatchKeywords

PRUNE_INTERVAL_SECONDS = 6 * 3600

logger = logging.getLogger(__name__)


def _parse_cron(schedule: str, timezone: str) -> CronTrigger:
    parts = schedule.split()
    if len(parts) != 5:
        raise ValueError(
            f"Invalid cron schedule '{schedule}'. Expected 5 parts: "
            "minute hour day month day_of_week"
        )
    return CronTrigger(
        minute=parts[0],
        hour=parts[1],
        day=parts[2],
        month=parts[3],
        day_of_week=parts[4],
        timezone=timezone,
    )


def _parse_hhmm(value: str) -> dtime:
    hour, _, minute = value.strip().partition(":")
    return dtime(int(hour), int(minute or 0))


_DAY_NAMES = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def _within_active_hours(
    now: datetime,
    weekday_start: str,
    weekday_end: str,
    weekend_start: str,
    weekend_end: str,
    quiet_days: list[str] | tuple[str, ...] = (),
) -> bool:
    """Return True if *now* (a tz-aware local datetime) falls inside the
    configured active window — weekday window Mon-Fri, weekend window Sat-Sun.
    Days named in *quiet_days* (e.g. ``["sun"]``) are quiet all day.
    """
    if _DAY_NAMES[now.weekday()] in {str(d).strip().lower()[:3] for d in quiet_days}:
        return False
    is_weekend = now.weekday() >= 5  # Sat=5, Sun=6
    start_s, end_s = (weekend_start, weekend_end) if is_weekend else (weekday_start, weekday_end)
    start, end = _parse_hhmm(start_s), _parse_hhmm(end_s)
    return start <= now.time() < end


def _active_hours_allow(now: datetime, active_hours: dict) -> bool:
    return _within_active_hours(
        now,
        active_hours.get("weekday_start", "00:00"),
        active_hours.get("weekday_end", "23:59"),
        active_hours.get("weekend_start", "00:00"),
        active_hours.get("weekend_end", "23:59"),
        active_hours.get("quiet_days") or (),
    )


class DigestScheduler:
    """Collect continuously; publish on explicit schedules; retry durable outbox messages."""

    def __init__(
        self,
        summarizer,
        watchlist: dict,
        notifiers: list[Callable],
        default_schedule: str = "0 9,16 * * *",
        timezone: str = "UTC",
        transcriber: Callable | None = None,
        data_dir: str = "data",
        top_stories_count: int = 5,
        lookback_buffer_hours: float = 2,
        watch_default_poll_minutes: int = 15,
        active_hours: dict | None = None,
        profile: dict | None = None,
        processor=None,
        pipeline_settings: dict | None = None,
    ):
        self.summarizer = summarizer
        self.notifiers = notifiers
        self.timezone = timezone
        self.default_schedule = default_schedule
        self.lookback_buffer_hours = lookback_buffer_hours
        self.top_stories_count = top_stories_count
        self._top_override: int | None = None
        self.active_hours = active_hours
        self._tzinfo = ZoneInfo(timezone)
        self._scheduler = AsyncIOScheduler(
            timezone=timezone,
            executors={"default": AsyncIOExecutor()},
            job_defaults={"coalesce": True, "max_instances": 1, "misfire_grace_time": 3600},
        )
        self._scheduler.add_listener(self._on_job_executed, EVENT_JOB_EXECUTED | EVENT_JOB_ERROR)
        self._watch_keywords = WatchKeywords(data_dir=data_dir)
        self.store = ArticleStore(data_dir)
        self.pipeline = DigestPipeline(
            summarizer,
            notifiers,
            self.store,
            self._watch_keywords,
            profile=profile,
            processor=processor,
            transcriber=transcriber,
            settings=pipeline_settings,
        )
        self._topics = []
        for topic in watchlist.get("topics", []):
            name = topic.get("name", "Unnamed")
            self._watch_keywords.seed_defaults(
                name, topic.get("keywords") or [], topic.get("exclude_keywords") or []
            )
            try:
                if topic.get("watch_mode"):
                    trigger = IntervalTrigger(
                        minutes=max(
                            1, int(topic.get("poll_interval_minutes") or watch_default_poll_minutes)
                        )
                    )
                    func, job_prefix = self._run_watch_topic_scheduled, "watch_"
                else:
                    trigger = _parse_cron(topic.get("schedule") or default_schedule, timezone)
                    func, job_prefix = self._run_topic_scheduled, "digest_"
                self._scheduler.add_job(
                    func,
                    trigger,
                    args=[topic],
                    id=job_prefix + name.lower().replace(" ", "_"),
                    replace_existing=True,
                )
                self._topics.append(topic)
                if topic.get("watch_mode") and topic.get("ignore_active_hours"):
                    self.pipeline.always_deliver.add(name)
            except ValueError as exc:
                logger.error("Skipping topic '%s': %s", name, exc)
        # Every source by URL (topic files and the central list), and the central
        # sources that belong to no topic: collected on their own, for routing only.
        for topic in self._topics:
            for source in topic.get("sources") or []:
                if isinstance(source, dict) and source.get("url"):
                    self.pipeline.source_config.setdefault(source["url"], source)
        unpinned = [
            s
            for s in watchlist.get("sources") or []
            if isinstance(s, dict) and s.get("url") and not s.get("topics")
        ]
        for source in unpinned:
            self.pipeline.source_config.setdefault(source["url"], source)
        self._shared_topic = {"name": SHARED_TOPIC, "sources": unpinned} if unpinned else None
        # Theme passes: when each channel last ran (monotonic seconds).
        self._theme_last: dict[str, float] = {}
        self._pruned: float | None = None  # monotonic time of the last prune
        if self._topics:
            interval = max(1, int((pipeline_settings or {}).get("collection_minutes", 15)))
            self._scheduler.add_job(
                self._collect_all,
                IntervalTrigger(minutes=interval),
                id="collect_articles",
                next_run_time=datetime.now(UTC),
            )
            self._scheduler.add_job(
                self._retry_delivery, IntervalTrigger(minutes=1), id="retry_delivery"
            )

    def _on_job_executed(self, event):
        if event.exception:
            logger.error("Digest job %s failed: %s", event.job_id, event.exception)

    def _in_active_hours(self) -> bool:
        if not self.active_hours:
            return True
        return _active_hours_allow(datetime.now(self._tzinfo), self.active_hours)

    async def _collect_all(self):
        # Collection deliberately continues during quiet hours and while the LLM is busy.
        for topic in self._topics:
            try:
                await self.pipeline.collect(topic)
            except Exception:
                logger.exception("Collection failed for %s; checkpoint retained", topic["name"])
        if self._shared_topic:
            try:
                await self.pipeline.collect(self._shared_topic)
            except Exception:
                logger.exception("Collection failed for unpinned sources; checkpoint retained")
        if self.summarizer is not None:
            try:
                await self.pipeline.route(self._topics)
            except Exception:
                logger.exception("Routing failed; stories stay with their own topics")
        # Pruning scans most tables; a few hours' extra history costs nothing.
        if self._pruned is None or time.monotonic() - self._pruned >= PRUNE_INTERVAL_SECONDS:
            await self.store.acall("prune", int(self.pipeline.settings.get("retention_days", 90)))
            self._pruned = time.monotonic()
        await self._urgent_pass()
        await self._theme_pass()

    def _destination_keys(self, topic: dict) -> frozenset[str]:
        return frozenset(d for d, _, _ in self.pipeline.destinations(topic))

    def _theme_channels(self) -> list[tuple[str, list[str]]]:
        """(channel, names of the topics that post there) for each themed channel."""
        out = []
        for channel in theme_settings(self.pipeline.settings)["channels"]:
            keys = self._destination_keys({"digest_channel": channel})
            topics = [
                t["name"]
                for t in self._topics
                if not t.get("watch_mode") and self._destination_keys(t) == keys
            ]
            if keys and topics:
                out.append((channel, topics))
        return out

    async def _theme_pass(
        self, topic: dict | None = None, max_age: float | None = None, force: bool = False
    ) -> None:
        """Run the theme pass for each themed channel that's due.

        Due means ``interval_minutes`` since its last pass, or *max_age* seconds
        when given (a topic digest refreshes its channel's themes first, so a
        story that just joined a theme isn't posted on its own). *topic* limits
        it to that topic's channel. Quiet hours skip it unless *force*.
        """
        if self.summarizer is None or (not force and not self._in_active_hours()):
            return
        interval = float(theme_settings(self.pipeline.settings)["interval_minutes"]) * 60
        wanted = self._destination_keys(topic) if topic is not None else None
        for channel, topics in self._theme_channels():
            if wanted is not None and self._destination_keys({"digest_channel": channel}) != wanted:
                continue
            due = interval if max_age is None else max_age
            last = self._theme_last.get(channel)
            if not force and last is not None and time.monotonic() - last < due:
                continue
            self._theme_last[channel] = time.monotonic()
            try:
                await self.pipeline.publish_themes(
                    channel, topics, delivery_allowed=None if force else self._in_active_hours
                )
            except Exception:
                logger.exception("Theme pass failed for %s", channel)

    async def run_themes_now(self) -> bool:
        """Run every themed channel's pass now (``!digest themes``); False if none."""
        if not self._theme_channels():
            return False
        await self._theme_pass(force=True)
        return True

    async def _urgent_pass(self, only: dict | None = None):
        """Post any topic's urgent stories to ``digest.urgent.channel`` straight away.

        A story qualifies when it passes its topic's normal relevance selection
        AND contains an alert keyword (``digest.urgent.alert_keywords`` plus the
        topic's own ``alert_keywords`` and ``urgent_keywords``) or states at least
        the topic's ``alert_min_affected`` people or records. Watch-mode topics
        post their own alerts, and join only with their ``urgent_keywords``
        (e.g. leak listings naming a hospital); a topic opts out with ``urgent: false``. At most ``max_per_day`` stories
        in any 24 hours; beyond that they wait for their normal digest. Quiet
        hours skip the pass, so overnight stories are checked in the morning.
        Qualifying stories from all topics are ranked together before the cap is
        spent. *only* limits the pass to one topic (a watch topic's own poll).
        """
        cfg = self.pipeline.settings.get("urgent") or {}
        channel = cfg.get("channel")
        if not channel or not self._in_active_hours():
            return
        base = list(cfg.get("alert_keywords") or [])
        topics: list[tuple[dict, list[str] | None]] = []
        for topic in [only] if only is not None else self._topics:
            if topic.get("urgent") is False:
                continue
            own = list(topic.get("urgent_keywords") or [])
            if topic.get("watch_mode"):
                # Its alert_keywords trigger its own alerts, not this route.
                terms = own
            else:
                terms = list(dict.fromkeys([*base, *(topic.get("alert_keywords") or []), *own]))
            if not terms and not alert_min_affected(topic, urgent_route=True):
                continue
            topics.append((topic, terms))
        if topics:
            await self.pipeline.publish_urgent(
                topics, channel, int(cfg.get("max_per_day", 10)), self._in_active_hours
            )

    async def _retry_delivery(self):
        if self._in_active_hours() or self.pipeline.always_deliver:
            await self.pipeline.flush(allowed=self._in_active_hours)

    async def _run_topic_scheduled(self, topic):
        if self._in_active_hours():
            await self._run_topic(topic, scheduled=True)

    async def _run_watch_topic_scheduled(self, topic):
        # ignore_active_hours topics (e.g. severe weather) post around the clock;
        # flush still holds back other topics' queued posts until active hours.
        if topic.get("ignore_active_hours") or self._in_active_hours():
            await self._run_watch_topic(topic, scheduled=True)

    async def _run_topic(self, topic, progress=None, override_channel=None, scheduled=False):
        if self.summarizer is None:
            logger.info("Skipping digest publish for %s — no LLM configured", topic["name"])
            if progress:
                await progress(
                    "Digest summaries unavailable (no LLM configured); feed collection is still running."
                )
            return
        if progress:
            await progress(f"Fetching articles for {topic['name']}...")
        try:
            await self.pipeline.collect_if_idle(topic)
            if override_channel is None:
                await self._theme_pass(topic, max_age=600)
            if progress:
                await progress("Selecting and summarizing relevant articles...")
            await self.pipeline.publish(
                topic,
                self._top_n(topic),
                override_channel,
                progress,
                delivery_allowed=self._in_active_hours if scheduled else None,
            )
        except Exception:
            logger.exception("Digest failed for %s; articles retained for retry", topic["name"])
            if progress:
                await progress(
                    "Digest could not finish. Collected articles remain queued for retry."
                )

    async def _run_watch_topic(self, topic, progress=None, override_channel=None, scheduled=False):
        added = await self.pipeline.collect_if_idle(topic)
        if topic.get("urgent_keywords") and topic.get("urgent") is not False:
            try:
                # Its urgent listings go to the urgent channel first; only this
                # topic, so a 10-minute poll doesn't re-rank every topic.
                await self._urgent_pass(only=topic)
            except Exception:
                logger.exception("Urgent publish failed; checking the watch destination")
        await self.pipeline.publish(
            topic,
            self._top_n(topic),
            override_channel,
            progress,
            urgent=True,
            delivery_allowed=self._in_active_hours if scheduled else None,
        )
        return bool(added)

    def _top_n(self, topic: dict) -> int:
        """The topic's own top_stories_count, else the (runtime-adjustable) global one."""
        if self._top_override is not None:
            return self._top_override
        topic_top_n = topic.get("top_stories_count")
        return max(
            1, min(20, int(topic_top_n) if topic_top_n is not None else self.top_stories_count)
        )

    def set_top_stories_count(self, n: int) -> None:
        """Update the number of top stories shown with full summaries (session only)."""
        self.top_stories_count = max(1, min(n, 20))
        self._top_override = self.top_stories_count
        logger.info("Top stories count set to %d", self.top_stories_count)

    def get_topic_names(self) -> list[str]:
        """Return names of all scheduled digest topics."""
        return [name for name, _tags, _next in self.get_topics()]

    def get_topics(self) -> list[tuple[str, list[str], object]]:
        """Return (name, tags, next_run_time) for all scheduled digest and watch-mode topics."""
        scheduled = {
            job.args[0]["name"]: getattr(job, "next_run_time", None)
            for job in self._scheduler.get_jobs()
            if job.id.startswith(("digest_", "watch_"))
        }
        return [
            (topic["name"], topic.get("tags", []), scheduled.get(topic["name"]))
            for topic in self._topics
        ]

    async def run_topic_now(self, topic_query: str, progress=None, override_channel=None) -> bool:
        """Run a topic whose name or tags contain *topic_query* (case-insensitive).

        Exact tag matches take priority over partial name matches so that e.g.
        ``!digest news`` runs the topic tagged ``news`` rather than the first
        topic whose name happens to contain the word "news".

        Args:
            progress: Optional async callable(str) forwarded to _run_topic for
                      stage status updates.
            override_channel: Fallback channel passed from on-demand commands so
                              the digest appears in the channel where it was typed
                              when no digest_channel is configured.

        Returns True if a matching topic was found and triggered, False otherwise.
        """
        query = topic_query.strip().lower()
        topic = self.find_watch_topic(query)
        if topic is not None:
            run = self._run_watch_topic if topic.get("watch_mode") else self._run_topic
            await run(topic, progress=progress, override_channel=override_channel)
            return True

        logger.warning("No topic matching query '%s'", topic_query)
        return False

    async def run_all_now(self, override_channel=None) -> None:
        """Trigger all digest and watch-mode topics immediately."""
        for job in self._scheduler.get_jobs():
            if job.id.startswith("digest_"):
                logger.info("Triggering on-demand digest for topic '%s'", job.args[0]["name"])
                await self._run_topic(job.args[0], override_channel=override_channel)
            elif job.id.startswith("watch_"):
                logger.info("Triggering on-demand poll for watch topic '%s'", job.args[0]["name"])
                await self._run_watch_topic(job.args[0], override_channel=override_channel)

    def find_watch_topic(self, topic_query: str) -> dict | None:
        """Return the watch-mode topic dict matching *topic_query* by tag or name, or None."""
        query = topic_query.strip().lower()
        for topic in self._topics:
            if query in [tag.lower() for tag in topic.get("tags", [])]:
                return topic
        for topic in self._topics:
            name = topic["name"].lower()
            if query in name or name in query:
                return topic
        return None

    def get_watch_topic_names(self) -> list[str]:
        """Return names of all watch-mode topics."""
        return [
            job.args[0]["name"]
            for job in self._scheduler.get_jobs()
            if job.id.startswith(("watch_", "digest_"))
        ]

    @property
    def watch_keywords(self) -> WatchKeywords:
        return self._watch_keywords

    def start(self):
        self._scheduler.start()
        logger.info("Digest scheduler started (%d topics)", len(self._topics))

    def shutdown(self):
        self._scheduler.shutdown(wait=False)
