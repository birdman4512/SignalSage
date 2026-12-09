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
from signalsage.digest.routing import TopicProfile, embedding_decision, unit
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
    pipeline, dest = make(tmp_path, {"keywords": "on", "ai": "off", "embeddings": "off"})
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
                {"n": "1", "topics": ["Tech", "Vulns", "Made up"], "reason": "fits"},
                {"n": "7", "topics": ["Tech"], "reason": "unknown number"},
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
    assert db.execute("SELECT COUNT(*) FROM embeddings").fetchone()[0] == 0


# --- embeddings stage -------------------------------------------------------
# Topic profiles come from each topic's own stories. Examples are spread so a
# topic's typical story sits at similarity ~0.64 to its average:
#   Vulns ≈ x axis, Tech ≈ y axis, World (the stories' home) ≈ z axis.

EXAMPLES = {
    "Vulns": [[1, 1.2, 0], [1, -1.2, 0]],
    "Tech": [[1.2, 1, 0], [-1.2, 1, 0]],
    "World": [[1.2, 0, 1], [-1.2, 0, 1]],
}
VECTORS = {
    "laptop": [0.1, 0.995, 0.0],  # clearly Tech
    "recipe": [0.0, 0.0, 1.0],  # clearly its home, World
    "router": [0.7, 0.7, 0.14],  # level between Vulns and Tech
}
EMBED = {"embeddings": "on", "ai": "on", "min_examples": 2}


def fake_embed(texts):
    out = []
    for text in texts:
        key = next(k for k in VECTORS if k.lower() in text.lower())
        out.append(unit(VECTORS[key]))
    return out


def with_embeddings(pipeline, fail=False, profiles=True):
    pipeline.summarizer.embedding_key = "fake/3"
    pipeline.summarizer.embed_texts = AsyncMock(
        side_effect=RuntimeError("down") if fail else fake_embed
    )
    if profiles:
        store = pipeline.store
        for topic, vectors in EXAMPLES.items():
            source = {"name": topic, "url": f"https://{topic.lower()}.test/feed"}
            for i, vector in enumerate(vectors):
                item = {
                    "title": f"{topic} example {i}",
                    "summary": "x",
                    "link": f"https://{topic.lower()}.test/{i}",
                    "published_ts": None,
                }
                store.ingest(topic, source, [item])
                with store.connect() as db:
                    (article,) = db.execute(
                        "SELECT id FROM articles WHERE json_extract(data,'$.title')=?",
                        (item["title"],),
                    ).fetchone()
                store.save_embeddings("fake/3", {article: unit(vector)})
                store.route(article, [], "example")  # not a routing candidate
    return pipeline


def test_profile_floor_and_decision():
    profiles = {name: TopicProfile([unit(v) for v in vs]) for name, vs in EXAMPLES.items()}
    assert round(profiles["Vulns"].floor, 2) == 0.64
    laptop, router, recipe = (unit(VECTORS[k]) for k in ("laptop", "router", "recipe"))
    routed, uncertain, _ = embedding_decision(
        laptop, ["Vulns", "Tech"], ["World"], profiles, 1, 0.03, 0.02
    )
    assert [name for name, _ in routed] == ["Tech"] and uncertain == []
    assert embedding_decision(router, ["Vulns", "Tech"], ["World"], profiles, 1, 0.03, 0.02)[
        :2
    ] == ([], ["Vulns", "Tech"])
    assert embedding_decision(recipe, ["Vulns", "Tech"], ["World"], profiles, 1, 0.03, 0.02)[
        :2
    ] == ([], [])
    # A topic without a profile yet is always left for the model.
    assert embedding_decision(laptop, ["Other"], [], profiles, 1, 0.03, 0.02)[1] == ["Other"]


async def test_clear_embedding_match_routes_without_a_model_call(tmp_path):
    pipeline, _ = make(tmp_path, EMBED)
    with_embeddings(pipeline)
    story = ingest(pipeline, "New laptop announced", "https://world.test/e1")
    metrics = await pipeline.route(TOPICS)
    assert metrics["embedding"] == 1 and metrics["calls"] == 0
    assert linked(pipeline, story) == ["Tech", "World"]
    pipeline.summarizer.route_batch.assert_not_awaited()


async def test_story_closest_to_its_own_topic_stays_without_a_model_call(tmp_path):
    pipeline, _ = make(tmp_path, EMBED)
    with_embeddings(pipeline)
    story = ingest(pipeline, "A soup recipe", "https://world.test/e2")
    await pipeline.route(TOPICS)
    assert linked(pipeline, story) == ["World"]
    pipeline.summarizer.route_batch.assert_not_awaited()
    assert (await pipeline.route(TOPICS))["considered"] == 0  # decided


async def test_unsure_embedding_goes_to_the_model_with_only_unsure_topics(tmp_path):
    route_batch = AsyncMock(side_effect=lambda arts, t: {a["id"]: (["Tech"], "fits") for a in arts})
    pipeline, _ = make(tmp_path, EMBED, route_batch)
    with_embeddings(pipeline)
    story = ingest(pipeline, "Home router flaw", "https://world.test/e3")
    await pipeline.route(TOPICS)
    sent = route_batch.await_args.args[0][0]
    assert sorted(sent["_choices"]) == ["Tech", "Vulns"]
    assert linked(pipeline, story) == ["Tech", "World"]


async def test_topics_without_enough_examples_go_to_the_model(tmp_path):
    route_batch = AsyncMock(return_value={})
    pipeline, _ = make(tmp_path, {**EMBED, "min_examples": 5}, route_batch)
    with_embeddings(pipeline)  # only two examples each
    ingest(pipeline, "New laptop announced", "https://world.test/e7")
    await pipeline.route(TOPICS)
    route_batch.assert_awaited_once()


async def test_routed_stories_are_not_used_as_examples(tmp_path):
    pipeline, _ = make(tmp_path, EMBED)
    with_embeddings(pipeline)
    story = ingest(pipeline, "New laptop announced", "https://world.test/e8")
    await pipeline.route(TOPICS)  # routed to Tech
    examples = pipeline.store.topic_examples("Tech", "fake/3", 0)
    assert len(examples) == 2 and linked(pipeline, story) == ["Tech", "World"]


async def test_shadow_embeddings_record_beside_the_model(tmp_path, caplog):
    route_batch = AsyncMock(side_effect=lambda arts, t: {a["id"]: ([], "none") for a in arts})
    pipeline, _ = make(tmp_path, {**EMBED, "embeddings": "shadow"}, route_batch)
    with_embeddings(pipeline)
    story = ingest(pipeline, "New laptop announced", "https://world.test/e4")
    with caplog.at_level("INFO"):
        await pipeline.route(TOPICS)
    route_batch.assert_awaited_once()  # shadow embeddings don't skip the model
    assert linked(pipeline, story) == ["World"]
    with pipeline.store.connect() as db:
        record = json.loads(
            db.execute("SELECT topics FROM routes WHERE article=?", (story,)).fetchone()[0]
        )
    assert record["embedding"]["routed"][0][0] == "Tech"
    assert "embeddings → Tech +" in caplog.text
    assert "3/3 topics have enough examples" in caplog.text


async def test_embeddings_are_stored_and_reused(tmp_path):
    pipeline, _ = make(tmp_path, EMBED)  # model decides nothing
    with_embeddings(pipeline)
    ingest(pipeline, "Home router flaw", "https://world.test/e5")
    await pipeline.route(TOPICS)
    calls = pipeline.summarizer.embed_texts.await_count
    pipeline._next_ai_route = 0
    await pipeline.route(TOPICS)  # story still undecided: looked at again
    assert pipeline.summarizer.embed_texts.await_count == calls == 1


async def test_embedding_failure_falls_back_to_the_model(tmp_path):
    route_batch = AsyncMock(side_effect=lambda arts, t: {a["id"]: (["Tech"], "fits") for a in arts})
    pipeline, _ = make(tmp_path, EMBED, route_batch)
    with_embeddings(pipeline, fail=True)
    story = ingest(pipeline, "New laptop announced", "https://world.test/e6")
    await pipeline.route(TOPICS)
    assert linked(pipeline, story) == ["Tech", "World"]


def test_old_embeddings_are_pruned_unless_voted(tmp_path):
    store = ArticleStore(str(tmp_path))
    store.save_embeddings("m", {"a": [1.0, 0.0], "b": [0.0, 1.0]})
    with store.connect() as db:
        db.execute("UPDATE embeddings SET created=0")
        db.execute("INSERT INTO feedback VALUES('b','user',1)")
    store.prune()
    assert list(store.embeddings(["a", "b"], "m")) == ["b"]


async def test_keyword_routing_is_shadow_by_default(tmp_path, caplog):
    pipeline, _ = make(tmp_path, {"ai": "off", "embeddings": "off"})
    story = ingest(pipeline, "CVE-2026-9 patched in browser", "https://world.test/k1")
    with caplog.at_level("INFO"):
        await pipeline.route(TOPICS)
    assert linked(pipeline, story) == ["World"]
    assert "keywords → Vulns" in caplog.text
    with pipeline.store.connect() as db:
        record = json.loads(db.execute("SELECT topics FROM routes").fetchone()[0])
    assert record["keyword"] == ["Vulns"] and record["routed"] == []


async def test_shadow_keyword_match_is_still_offered_to_the_model(tmp_path):
    route_batch = AsyncMock(side_effect=lambda arts, t: {a["id"]: ([], "none") for a in arts})
    pipeline, _ = make(tmp_path, {"ai": "on", "embeddings": "off"}, route_batch)
    story = ingest(pipeline, "CVE-2026-8 found in a recipe app", "https://world.test/k2")
    await pipeline.route(TOPICS)
    assert "Vulns" in route_batch.await_args.args[0][0]["_choices"]
    assert linked(pipeline, story) == ["World"]  # the model said no


async def test_embedding_per_pass_limit_defers_the_rest(tmp_path):
    route_batch = AsyncMock(return_value={})
    pipeline, _ = make(
        tmp_path,
        {"embeddings": "on", "ai": "on", "embed_batch_size": 1, "max_embed_per_pass": 1},
        route_batch,
    )
    with_embeddings(pipeline)
    ingest(pipeline, "Home router flaw", "https://world.test/d1")
    ingest(pipeline, "Another router flaw", "https://world.test/d2")
    metrics = await pipeline.route(TOPICS)
    assert metrics["deferred"] == 1
    assert len(route_batch.await_args.args[0]) == 1  # only the embedded story


async def test_embedding_daily_cap_falls_back_to_the_model(tmp_path):
    route_batch = AsyncMock(return_value={})
    pipeline, _ = make(
        tmp_path,
        {"embeddings": "on", "ai": "on", "max_embed_stories_per_day": 0},
        route_batch,
    )
    with_embeddings(pipeline)
    ingest(pipeline, "Home router flaw", "https://world.test/d3")
    await pipeline.route(TOPICS)
    assert len(route_batch.await_args.args[0]) == 1


def test_migration_4_undoes_unposted_keyword_routes(tmp_path):
    from signalsage.digest.migrations import MIGRATIONS

    db = sqlite3.connect(tmp_path / "a.sqlite3")
    db.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
    for version in (1, 2, 3):
        db.executescript(MIGRATIONS[version])
        if version == 2:
            db.execute("ALTER TABLE topic_articles ADD COLUMN routed TEXT")
    db.execute("INSERT INTO schema_version VALUES(3)")
    db.executemany(
        "INSERT INTO topic_articles(topic,article,state,routed) VALUES(?,?,?,?)",
        [
            ("Sec", "a", "discovered", "keyword match (3)"),
            ("Sec", "b", "delivered", "keyword match (3)"),
            ("Sec", "c", "discovered", None),
        ],
    )
    db.execute("INSERT INTO routes VALUES('a','keywords','{}',0)")
    db.commit()
    migrate(db)
    left = sorted(r[0] for r in db.execute("SELECT article FROM topic_articles"))
    assert left == ["b", "c"]
    assert db.execute("SELECT COUNT(*) FROM routes").fetchone()[0] == 0
