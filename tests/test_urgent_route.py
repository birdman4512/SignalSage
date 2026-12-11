"""Global urgent route: any topic's alerts go to one channel, capped, not repeated."""

import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from signalsage.config import ConfigError, validate_config
from signalsage.digest.pipeline import DigestPipeline
from signalsage.digest.ranking import affected_count
from signalsage.digest.store import ArticleStore
from signalsage.digest.watch import WatchKeywords
from signalsage.scheduler import DigestScheduler

SOURCE = {"name": "Feed", "url": "https://source.test/feed"}
TOPIC = {"name": "Security", "keywords": ["CVE"], "digest_channel": "#news", "sources": [SOURCE]}
URGENT = {"channel": "#general", "max_per_day": 10, "alert_keywords": ["zero-day"]}


def story(n, title, published=None):
    return {
        "title": title,
        "summary": f"Details for story {n}: CVE-2026-{n:04d} affects many systems.",
        "link": f"https://source.test/{n}",
        "published_ts": published,
    }


def make(tmp_path, settings=None):
    store = ArticleStore(str(tmp_path))
    keywords = WatchKeywords(str(tmp_path))
    keywords.seed_defaults(TOPIC["name"], ["CVE"], [])
    sent: list[tuple[str, dict, dict]] = []

    async def send(topic, summary, channel=None, meta=None):
        sent.append((channel, json.loads(summary), meta))
        meta["_ack"](1)

    send.__self__ = SimpleNamespace(  # type: ignore[attr-defined]
        platform_name="slack",
        digest_destination=lambda channel=None: ("slack", channel),
    )

    async def summarize(articles, interests):
        return {a["id"]: {"summary": "Summary.", "evidence": "Details for story"} for a in articles}

    summarizer = SimpleNamespace(
        cache_key="k",
        batch_size=8,
        summarize_batch=AsyncMock(side_effect=summarize),
        judge_relevance_batch=AsyncMock(return_value={}),
    )
    pipeline = DigestPipeline(
        summarizer,
        [send],
        store,
        keywords,
        settings={"fetch_article_text": False, "urgent": URGENT, **(settings or {})},
    )
    return pipeline, store, sent


async def test_urgent_story_goes_to_urgent_channel_and_digest_skips_it(tmp_path):
    pipeline, store, sent = make(tmp_path)
    store.ingest(
        TOPIC["name"],
        SOURCE,
        [story(1, "Vendor fixes CVE-2026-0001 zero-day"), story(2, "CVE-2026-0002 patched")],
    )

    await pipeline.publish(TOPIC, 3, urgent=True, alert_terms=["zero-day"], channel="#general")
    assert [(c, [i["headline"] for i in s["items"]]) for c, s, _ in sent] == [
        ("#general", ["Vendor fixes CVE-2026-0001 zero-day"])
    ]
    assert sent[0][2]["urgent_route"] is True
    assert store.urgent_count("slack:#general", time.time() - 60) == 1

    await pipeline.publish(TOPIC, 3)
    channel, digest, _ = sent[1]
    assert channel == "#news"
    titles = [i["headline"] for i in digest["items"]] + [m["headline"] for m in digest["more"]]
    assert titles == ["CVE-2026-0002 patched"]


async def test_old_matches_wait_for_the_digest(tmp_path):
    pipeline, store, sent = make(tmp_path)
    now = time.time()
    store.ingest(
        TOPIC["name"],
        SOURCE,
        [
            story(1, "CVE-2026-0001 zero-day", now - 2 * 86400),
            story(2, "CVE-2026-0002 zero-day", now - 20 * 3600),  # most of a day: not urgent
            story(3, "CVE-2026-0003 zero-day", now - 10 * 3600),  # overnight: still urgent
        ],
    )
    await pipeline.publish(TOPIC, 3, urgent=True, alert_terms=["zero-day"], channel="#general")
    assert [s["items"][0]["headline"] for _, s, _ in sent] == ["CVE-2026-0003 zero-day"]


async def test_urgent_max_age_is_configurable(tmp_path):
    pipeline, store, sent = make(tmp_path)
    pipeline.settings["urgent"] = {**URGENT, "max_age_hours": 24}
    store.ingest(
        TOPIC["name"], SOURCE, [story(1, "CVE-2026-0001 zero-day", time.time() - 20 * 3600)]
    )
    await pipeline.publish(TOPIC, 3, urgent=True, alert_terms=["zero-day"], channel="#general")
    assert len(sent) == 1


async def test_watch_topic_alerts_do_not_count_toward_the_cap(tmp_path):
    pipeline, store, sent = make(tmp_path)
    store.ingest(TOPIC["name"], SOURCE, [story(1, "CVE-2026-0001 zero-day")])
    watch = {**TOPIC, "digest_channel": "#general", "alert_keywords": ["zero-day"]}

    await pipeline.publish(watch, 3, urgent=True)
    assert len(sent) == 1
    assert store.urgent_count("slack:#general", time.time() - 60) == 0


def _scheduler(pipeline, store, topics, active=True):
    scheduler = DigestScheduler.__new__(DigestScheduler)
    scheduler.pipeline = pipeline
    scheduler.store = store
    scheduler._topics = topics
    scheduler._in_active_hours = lambda: active
    return scheduler


async def test_urgent_pass_checks_topics_respects_opt_out_and_topic_terms(tmp_path):
    pipeline, store, sent = make(tmp_path)
    solar = {**TOPIC, "name": "Solar", "alert_keywords": ["geomagnetic storm"]}
    quiet = {**TOPIC, "name": "VIP", "urgent": False}
    watch = {**TOPIC, "name": "Weather", "watch_mode": True}
    for topic in (solar, quiet, watch):
        pipeline.keywords.seed_defaults(topic["name"], ["CVE"], [])
    store.ingest("Solar", SOURCE, [story(1, "Severe geomagnetic storm hits CVE-2026-0001 radios")])
    store.ingest("VIP", SOURCE, [story(2, "CVE-2026-0002 zero-day")])
    store.ingest("Weather", SOURCE, [story(3, "CVE-2026-0003 zero-day")])

    await _scheduler(pipeline, store, [solar, quiet, watch])._urgent_pass()

    assert [(c, s["items"][0]["headline"]) for c, s, _ in sent] == [
        ("#general", "Severe geomagnetic storm hits CVE-2026-0001 radios")
    ]


@pytest.mark.parametrize(
    ("text", "count"),
    [
        ("DoorDash - 273,905,108 breached accounts", 273_905_108),
        ("Retailer says 1.2 million customers affected", 1_200_000),
        ("Hackers stole data of 5m users", 5_000_000),
        ("2.3bn records exposed", 2_300_000_000),
        ("70,000 customers affected", 70_000),
        ("Gang demands a $5 million ransom", 0),
        ("In 2024 customers complained", 2024),
    ],
)
def test_affected_count_reads_people_and_records_not_money(text, count):
    assert affected_count(text) == count


async def test_urgent_pass_takes_stories_over_the_topic_minimum_affected(tmp_path):
    pipeline, store, sent = make(tmp_path, {"urgent": {**URGENT, "alert_keywords": []}})
    breaches = {**TOPIC, "name": "Breaches", "alert_min_affected": 1_000_000}
    world = {**TOPIC, "name": "World"}  # no minimum: counts alone never alert
    for topic in (breaches, world):
        pipeline.keywords.seed_defaults(topic["name"], ["CVE"], [])
    store.ingest(
        "Breaches",
        SOURCE,
        [
            story(1, "CVE-2026-0001 breach exposes 1.2 million customers"),
            story(2, "CVE-2026-0002 breach: 70,000 customers affected"),
            story(3, "CVE-2026-0003 gang demands $5 million ransom"),
        ],
    )
    store.ingest("World", SOURCE, [story(4, "CVE-2026-0004 floods displace 2 million people")])

    await _scheduler(pipeline, store, [breaches, world])._urgent_pass()

    assert [(c, s["items"][0]["headline"]) for c, s, _ in sent] == [
        ("#general", "CVE-2026-0001 breach exposes 1.2 million customers")
    ]


async def test_urgent_pass_stops_at_daily_cap_and_in_quiet_hours(tmp_path):
    pipeline, store, sent = make(tmp_path, {"urgent": {**URGENT, "max_per_day": 2}})
    store.ingest(
        TOPIC["name"],
        SOURCE,
        [story(n, f"CVE-2026-{n:04d} zero-day number {n}") for n in (1, 2, 3)],
    )

    await _scheduler(pipeline, store, [TOPIC], active=False)._urgent_pass()
    assert sent == []

    scheduler = _scheduler(pipeline, store, [TOPIC])
    await scheduler._urgent_pass()
    await scheduler._urgent_pass()
    assert sum(len(s["items"]) for _, s, _ in sent) == 2


def test_urgent_config_validation():
    assert validate_config({"digest": {"urgent": URGENT}})
    with pytest.raises(ConfigError, match="channel"):
        validate_config({"digest": {"urgent": {"max_per_day": 3}}})
    with pytest.raises(ConfigError, match="max_per_day"):
        validate_config({"digest": {"urgent": {"channel": "#g", "max_per_day": 0}}})


async def test_daily_cap_goes_to_highest_ranked_topic(tmp_path):
    pipeline, store, sent = make(tmp_path, {"urgent": {**URGENT, "max_per_day": 1}})
    preferred = {**TOPIC, "name": "Preferred", "profile": {"products": ["Acme VPN"]}}
    pipeline.keywords.seed_defaults(preferred["name"], ["CVE"], [])
    store.ingest(TOPIC["name"], SOURCE, [story(1, "Generic CVE zero-day")])
    store.ingest(preferred["name"], SOURCE, [story(2, "Acme VPN CVE zero-day")])

    await _scheduler(pipeline, store, [TOPIC, preferred])._urgent_pass()

    assert [digest["items"][0]["headline"] for _, digest, _ in sent] == ["Acme VPN CVE zero-day"]


async def test_one_failing_topic_does_not_stop_other_urgent_stories(tmp_path):
    pipeline, store, sent = make(tmp_path)
    broken = {**TOPIC, "name": "Broken"}
    for topic in (TOPIC, broken):
        pipeline.keywords.seed_defaults(topic["name"], ["CVE"], [])
    store.ingest(TOPIC["name"], SOURCE, [story(1, "CVE-2026-0001 zero-day")])
    start_run = pipeline._start_run

    async def flaky(topic, *args, **kwargs):
        if topic["name"] == "Broken":
            raise RuntimeError("bad topic")
        return await start_run(topic, *args, **kwargs)

    pipeline._start_run = flaky
    await _scheduler(pipeline, store, [broken, TOPIC])._urgent_pass()
    assert [d["items"][0]["headline"] for _, d, _ in sent] == ["CVE-2026-0001 zero-day"]


async def test_urgent_pass_can_be_limited_to_one_topic(tmp_path):
    pipeline, store, sent = make(tmp_path)
    other = {**TOPIC, "name": "Other"}
    for topic in (TOPIC, other):
        pipeline.keywords.seed_defaults(topic["name"], ["CVE"], [])
    store.ingest(TOPIC["name"], SOURCE, [story(1, "CVE-2026-0001 zero-day")])
    store.ingest("Other", SOURCE, [story(2, "CVE-2026-0002 zero-day")])
    scheduler = _scheduler(pipeline, store, [TOPIC, other])

    await scheduler._urgent_pass(only=other)
    assert [d["items"][0]["headline"] for _, d, _ in sent] == ["CVE-2026-0002 zero-day"]
