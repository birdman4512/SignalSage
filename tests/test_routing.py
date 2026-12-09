"""Story routing: stories from any source reach the topics they belong to."""

import json
import sqlite3
import textwrap
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from signalsage.config import ConfigError, load_digests, validate_digests
from signalsage.digest.migrations import migrate
from signalsage.digest.pipeline import DigestPipeline
from signalsage.digest.store import ArticleStore
from signalsage.digest.summarizer import DigestSummarizer
from signalsage.digest.watch import WatchKeywords

WORLD_SOURCE = {"name": "World", "url": "https://world.test/feed"}
WEATHER_SOURCE = {"name": "Weather", "url": "https://weather.test/feed", "share": False}
WORLD = {"name": "World", "sources": [WORLD_SOURCE], "digest_channel": "#world"}
VULN = {
    "name": "Vulns",
    "description": "Software vulnerabilities and patches.",
    "keywords": ["CVE"],
    "sources": [],
    "digest_channel": "#vulns",
}
TECH = {
    "name": "Tech",
    "description": "Technology industry news.",
    "sources": [],
    "digest_channel": "#tech",
}
TOPICS = [WORLD, VULN, TECH]


class Destination:
    platform_name = "slack"

    def __init__(self):
        self.messages = []

    def digest_destination(self, channel=None):
        return "slack", channel or "C123"

    async def send(self, topic, summary, channel=None, meta=None):
        self.messages.append((topic, json.loads(summary), channel, meta))
        meta["_ack"](1)


def make(tmp_path, routing=None, route_batch=None):
    dest = Destination()
    store = ArticleStore(str(tmp_path))
    keywords = WatchKeywords(str(tmp_path))
    for topic in TOPICS:
        keywords.seed_defaults(topic["name"], topic.get("keywords") or [], [])
    summarizer = SimpleNamespace(
        cache_key="test-model-v1",
        summarize_article=AsyncMock(
            return_value={"summary": "A thing happened.", "evidence": "A thing happened"}
        ),
        judge_relevance=AsyncMock(return_value=(False, "Not relevant")),
        route_batch=route_batch or AsyncMock(return_value={}),
    )
    settings = {"fetch_article_text": False, "headline_count": 0}
    if routing is not None:
        settings["routing"] = routing
    pipeline = DigestPipeline(summarizer, [dest.send], store, keywords, settings=settings)
    pipeline.source_config = {s["url"]: s for s in (WORLD_SOURCE, WEATHER_SOURCE)}
    return pipeline, dest


def ingest(pipeline, title, link, source=WORLD_SOURCE, topic="World"):
    item = {"title": title, "summary": "A thing happened.", "link": link, "published_ts": None}
    pipeline.store.ingest(topic, source, [item])
    return pipeline.store.route_candidates(0)[0]["id"]


def linked(pipeline, article_id):
    with pipeline.store.connect() as db:
        rows = db.execute("SELECT topic FROM topic_articles WHERE article=?", (article_id,))
        return sorted(r[0] for r in rows)


async def test_headline_keyword_routes_a_story_from_another_topics_source(tmp_path):
    pipeline, dest = make(tmp_path, {"ai": "off"})
    story = ingest(pipeline, "CVE-2026-1 patched in browser", "https://world.test/1")
    metrics = await pipeline.route(TOPICS)
    assert metrics["keyword"] == 1
    assert linked(pipeline, story) == ["Vulns", "World"]
    await pipeline.publish(VULN, 3)
    assert dest.messages and dest.messages[0][2] == "#vulns"
    # Decided once: the next pass leaves it alone.
    assert (await pipeline.route(TOPICS))["considered"] == 0


async def test_unshared_source_is_never_routed(tmp_path):
    pipeline, _ = make(tmp_path, {"ai": "on"})
    story = ingest(
        pipeline, "CVE-2026-2 storm warning", "https://weather.test/1", WEATHER_SOURCE, "World"
    )
    await pipeline.route(TOPICS)
    assert linked(pipeline, story) == ["World"]
    pipeline.summarizer.route_batch.assert_not_awaited()


async def test_ai_routes_a_story_and_publish_does_not_judge_it_again(tmp_path):
    route_batch = AsyncMock(
        side_effect=lambda arts, topics: {a["id"]: (["Tech"], "Chips") for a in arts}
    )
    pipeline, dest = make(tmp_path, {"ai": "on"}, route_batch)
    story = ingest(pipeline, "New laptop chip announced", "https://world.test/2")
    metrics = await pipeline.route(TOPICS)
    assert metrics["ai"] == 1 and metrics["calls"] == 1
    sent = route_batch.await_args.args
    assert {t["name"] for t in sent[1]} == {"Vulns", "Tech"}  # only routed topics
    assert linked(pipeline, story) == ["Tech", "World"]
    await pipeline.publish(TECH, 3)
    assert dest.messages[0][2] == "#tech"
    pipeline.summarizer.judge_relevance.assert_not_awaited()


async def test_shadow_mode_records_but_does_not_route(tmp_path):
    route_batch = AsyncMock(
        side_effect=lambda arts, topics: {a["id"]: (["Tech"], "Chips") for a in arts}
    )
    pipeline, _ = make(tmp_path, {"ai": "shadow"}, route_batch)
    story = ingest(pipeline, "New laptop chip announced", "https://world.test/3")
    metrics = await pipeline.route(TOPICS)
    assert metrics["shadow"] == 1 and metrics["ai"] == 0
    assert linked(pipeline, story) == ["World"]
    with pipeline.store.connect() as db:
        state, topics = db.execute("SELECT state, topics FROM routes").fetchone()
    assert state == "shadow" and json.loads(topics)["shadow"][0][0] == "Tech"


async def test_model_calls_respect_interval_and_daily_cap(tmp_path):
    route_batch = AsyncMock(return_value={})  # model decides nothing: stays undecided
    pipeline, _ = make(
        tmp_path, {"ai": "on", "ai_batch_size": 1, "max_ai_calls_per_day": 2}, route_batch
    )
    for i in range(3):
        ingest(pipeline, f"Unrelated story {i}", f"https://world.test/c{i}")
    await pipeline.route(TOPICS)
    assert route_batch.await_count == 2  # cap, not one call per story
    await pipeline.route(TOPICS)
    assert route_batch.await_count == 2  # interval not yet due
    pipeline._next_ai_route = 0
    await pipeline.route(TOPICS)
    assert route_batch.await_count == 2  # cap still spent


async def test_routing_can_be_switched_off(tmp_path):
    pipeline, _ = make(tmp_path, False)
    story = ingest(pipeline, "CVE-2026-3 patched", "https://world.test/4")
    await pipeline.route(TOPICS)
    assert linked(pipeline, story) == ["World"]


async def test_route_batch_only_accepts_each_articles_allowed_topics():
    llm = AsyncMock()
    llm.complete.return_value = json.dumps(
        {
            "routes": [
                {"art_id": "a1", "topics": ["Tech", "Vulns", "Made up"], "reason": "fits"},
                {"art_id": "zzz", "topics": ["Tech"], "reason": "unknown id"},
            ]
        }
    )
    summarizer = DigestSummarizer(llm)
    article = {"id": "a1", "title": "Chip", "summary": "x", "_choices": ["Tech"]}
    topics = [{"name": "Tech", "description": "t"}, {"name": "Vulns", "description": "v"}]
    assert await summarizer.route_batch([article], topics) == {"a1": (["Tech"], "fits")}
    schema = llm.complete.await_args.kwargs["json_schema"]
    enum = schema["properties"]["routes"]["items"]["properties"]["topics"]["items"]["enum"]
    assert enum == ["Tech", "Vulns"]


def _write(path, text):
    path.write_text(textwrap.dedent(text), encoding="utf-8")


def test_central_sources_feed_their_topics(tmp_path):
    digests = tmp_path / "digests"
    digests.mkdir()
    _write(digests / "a.yaml", 'name: "Alpha"\n')
    _write(digests / "b.yaml", 'name: "Beta"\nsources:\n  - url: "https://b.test/feed"\n')
    _write(
        tmp_path / "sources.yaml",
        """
        sources:
          - name: "Both"
            url: "https://both.test/feed"
            topics: ["Alpha", "beta"]
          - name: "Routing only"
            url: "https://pool.test/feed"
        """,
    )
    watchlist = validate_digests(load_digests(str(digests)))
    urls = {t["name"]: [s["url"] for s in t["sources"]] for t in watchlist["topics"]}
    assert urls == {
        "Alpha": ["https://both.test/feed"],
        "Beta": ["https://b.test/feed", "https://both.test/feed"],
    }
    assert len(watchlist["sources"]) == 2


def test_central_source_naming_an_unknown_topic_is_rejected(tmp_path):
    digests = tmp_path / "digests"
    digests.mkdir()
    _write(digests / "a.yaml", 'name: "Alpha"\n')
    _write(
        tmp_path / "sources.yaml",
        'sources:\n  - url: "https://x.test/feed"\n    topics: ["Gamma"]\n',
    )
    with pytest.raises(ConfigError, match="unknown topic"):
        validate_digests(load_digests(str(digests)))


def test_version_1_database_upgrades_in_place(tmp_path):
    from signalsage.digest.migrations import MIGRATIONS

    path = tmp_path / "articles.sqlite3"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
    db.executescript(MIGRATIONS[1])
    db.execute("INSERT INTO schema_version VALUES(1)")
    db.commit()
    migrate(db)
    columns = {r[1] for r in db.execute("PRAGMA table_info(topic_articles)")}
    assert "routed" in columns
    assert db.execute("SELECT COUNT(*) FROM routes").fetchone()[0] == 0
