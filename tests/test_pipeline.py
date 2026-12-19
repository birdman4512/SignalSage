import asyncio
import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from signalsage.digest.pipeline import DigestPipeline
from signalsage.digest.store import ArticleStore
from signalsage.digest.watch import WatchKeywords
from signalsage.intel.base import IntelResult
from signalsage.ioc.models import IOCType
from signalsage.ioc.processor import IOCProcessor

SOURCE = {"name": "Feed", "url": "https://source.test/feed"}
TOPIC = {"name": "Security", "keywords": ["CVE"], "sources": [SOURCE]}
ARTICLE = {
    "title": "CVE-2026-1234 receives a patch",
    "summary": "A patch is available for CVE-2026-1234. It fixes a buffer overflow.",
    "link": "https://source.test/story",
    "published_ts": None,
}


class Destination:
    platform_name = "slack"

    def __init__(self):
        self.messages = []
        self.error = None

    def digest_destination(self, channel=None):
        return "slack", channel or "C123"

    async def send(self, topic, summary, channel=None, meta=None):
        if self.error:
            raise self.error
        self.messages.append((topic, json.loads(summary), channel, meta))
        meta["_ack"](1)


def make_pipeline(tmp_path, destination=None, **kwargs):
    dest = destination or Destination()
    store = ArticleStore(str(tmp_path))
    keywords = WatchKeywords(str(tmp_path))
    keywords.seed_defaults(TOPIC["name"], ["CVE"], [])
    summarizer = SimpleNamespace(
        cache_key="test-model-v1",
        summarize_article=AsyncMock(
            return_value={"summary": "A patch is available.", "evidence": "A patch is available"}
        ),
        judge_relevance=AsyncMock(return_value=(True, "Relevant")),
    )
    pipeline = DigestPipeline(
        summarizer, [dest.send], store, keywords, settings={"fetch_article_text": False}, **kwargs
    )
    return pipeline, dest


def ingest(pipeline, item=None, topic=TOPIC):
    return pipeline.store.ingest(topic["name"], SOURCE, [item or ARTICLE])


async def test_model_failure_does_not_lose_article_after_restart(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline)
    pipeline.summarizer.summarize_article.side_effect = RuntimeError("model unavailable")
    await pipeline.publish(TOPIC, 5)
    assert dest.messages == []
    assert len(pipeline.store.candidates(TOPIC["name"], "profile")) == 1
    restarted, _ = make_pipeline(tmp_path, dest)
    await restarted.publish(TOPIC, 5)
    assert len(dest.messages) == 1
    assert restarted.store.status()["pending_deliveries"] == 0


async def test_delivery_failure_retries_from_persisted_summary(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline)
    dest.error = RuntimeError("Slack unavailable")
    await pipeline.publish(TOPIC, 5)
    assert pipeline.store.status()["pending_deliveries"] == 1
    restarted, _ = make_pipeline(tmp_path, dest)
    dest.error = None
    await restarted.flush(force=True)
    assert len(dest.messages) == 1
    restarted.summarizer.summarize_article.assert_not_awaited()
    await restarted.publish(TOPIC, 5)
    assert len(dest.messages) == 1


async def test_cross_topic_dedup_before_model_and_per_destination(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline)
    other = {**TOPIC, "name": "Research"}
    ingest(pipeline, topic=other)
    await pipeline.publish(TOPIC, 5)
    await pipeline.publish(other, 5)
    assert len(dest.messages) == 1
    assert pipeline.summarizer.summarize_article.await_count == 1
    await pipeline.publish(other, 5, override_channel="C456")
    assert len(dest.messages) == 2
    assert pipeline.summarizer.summarize_article.await_count == 1  # cached summary


async def test_pending_delivery_reserves_article_across_topics(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline)
    other = {**TOPIC, "name": "Research"}
    ingest(pipeline, topic=other)
    dest.error = RuntimeError("offline")
    await pipeline.publish(TOPIC, 5)
    await pipeline.publish(other, 5)
    assert pipeline.store.status()["pending_deliveries"] == 1
    assert pipeline.summarizer.summarize_article.await_count == 1


UPDATED = {
    **ARTICLE,
    "summary": "CVE-2026-1234 is now actively exploited. A second patch was released.",
}


def age_deliveries(pipeline, hours):
    with pipeline.store.connect() as db:
        db.execute("UPDATE outbox SET created=created-?", (hours * 3600,))


async def test_same_url_revision_waits_for_repost_window(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline)
    await pipeline.publish(TOPIC, 5)
    ingest(pipeline, UPDATED)
    await pipeline.publish(TOPIC, 5)
    assert len(dest.messages) == 1  # a revision within 24 h is held back
    age_deliveries(pipeline, 25)
    await pipeline.publish(TOPIC, 5)
    assert len(dest.messages) == 2  # after the window, the update posts
    assert pipeline.summarizer.summarize_article.await_count == 2


async def test_same_url_revision_held_back_across_topics(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    other = {**TOPIC, "name": "Research"}
    ingest(pipeline)
    await pipeline.publish(TOPIC, 5)
    ingest(pipeline, UPDATED, topic=other)
    await pipeline.publish(other, 5)
    assert len(dest.messages) == 1
    # Another destination hasn't had the story, so it still gets it.
    await pipeline.publish(other, 5, override_channel="C456")
    assert len(dest.messages) == 2


async def test_stale_revision_does_not_repost_after_window(tmp_path):
    # A live blog revised an hour after it was posted, still the newest version
    # 25 h later, is the same news cycle: it must not post again.
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline)
    await pipeline.publish(TOPIC, 5)
    ingest(pipeline, UPDATED)
    with pipeline.store.connect() as db:
        db.execute("UPDATE outbox SET created=created-?", (25 * 3600,))
        db.execute("UPDATE articles SET collected=collected-?", (24 * 3600,))
    await pipeline.publish(TOPIC, 5)
    assert len(dest.messages) == 1
    # A revision collected a full window after the post is news again.
    ingest(pipeline, {**UPDATED, "summary": "A third patch fixes the bypass of the second."})
    await pipeline.publish(TOPIC, 5)
    assert len(dest.messages) == 2


async def test_repost_window_is_configurable(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    pipeline.settings["repost_window_hours"] = 48
    ingest(pipeline)
    await pipeline.publish(TOPIC, 5)
    ingest(pipeline, UPDATED)
    age_deliveries(pipeline, 25)
    await pipeline.publish(TOPIC, 5)
    assert len(dest.messages) == 1
    pipeline.settings["repost_window_hours"] = 0  # 0: every revision posts
    await pipeline.publish(TOPIC, 5)
    assert len(dest.messages) == 2


async def test_canonical_tracking_urls_do_not_duplicate(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline)
    ingest(pipeline, {**ARTICLE, "link": ARTICLE["link"] + "?utm_source=email#top"})
    await pipeline.publish(TOPIC, 5)
    assert len(dest.messages[0][1]["items"]) == 1


async def test_profile_change_reconsiders_rejected_articles(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(
        pipeline,
        {**ARTICLE, "title": "Radio release", "summary": "A new radio transceiver is available."},
    )
    await pipeline.publish(TOPIC, 5)
    assert not dest.messages
    pipeline.keywords.add(TOPIC["name"], "radio")
    await pipeline.publish(TOPIC, 5)
    assert len(dest.messages) == 1


async def test_collection_failure_does_not_advance_checkpoint(tmp_path, monkeypatch):
    pipeline, _ = make_pipeline(tmp_path)
    ingest(pipeline)
    before = pipeline.store.checkpoint(TOPIC["name"], SOURCE["url"])
    monkeypatch.setattr(
        "signalsage.digest.pipeline.collect_source", AsyncMock(return_value=([], "HTTP error"))
    )
    await pipeline.collect(TOPIC)
    assert pipeline.store.checkpoint(TOPIC["name"], SOURCE["url"]) == before
    assert pipeline.store.status()["source_errors"] == 1


def _age_failure(store, hours_down, hours_since_attempt):
    now = time.time()
    with store.connect() as db:
        db.execute(
            "UPDATE sources SET failing_since=?, last_attempt=? WHERE topic=? AND url=?",
            (
                now - hours_down * 3600,
                now - hours_since_attempt * 3600,
                TOPIC["name"],
                SOURCE["url"],
            ),
        )


async def test_long_failing_source_is_retried_once_per_window(tmp_path, monkeypatch):
    pipeline, _ = make_pipeline(tmp_path)
    store = pipeline.store
    fetch = AsyncMock(return_value=([], "Source download failed"))
    monkeypatch.setattr("signalsage.digest.pipeline.collect_source", fetch)

    await pipeline.collect(TOPIC)
    assert fetch.await_count == 1
    _age_failure(store, hours_down=2, hours_since_attempt=0.5)  # failing, but not for long
    pipeline._source_cache.clear()
    await pipeline.collect(TOPIC)
    assert fetch.await_count == 2

    _age_failure(store, hours_down=30, hours_since_attempt=0.5)  # down for a day, tried recently
    pipeline._source_cache.clear()
    await pipeline.collect(TOPIC)
    assert fetch.await_count == 2  # skipped
    assert store.source_backoff(TOPIC["name"], SOURCE["url"], 6) == pytest.approx(30, abs=0.1)

    _age_failure(store, hours_down=30, hours_since_attempt=7)  # its retry is due
    pipeline._source_cache.clear()
    await pipeline.collect(TOPIC)
    assert fetch.await_count == 3


async def test_one_success_ends_a_source_backoff(tmp_path, monkeypatch):
    pipeline, _ = make_pipeline(tmp_path)
    store = pipeline.store
    monkeypatch.setattr(
        "signalsage.digest.pipeline.collect_source", AsyncMock(return_value=([], "HTTP error"))
    )
    await pipeline.collect(TOPIC)
    with store.connect() as db:
        first = db.execute("SELECT failing_since FROM sources").fetchone()[0]
    assert first is not None
    pipeline._source_cache.clear()
    await pipeline.collect(TOPIC)  # a second failure keeps the original start
    with store.connect() as db:
        assert db.execute("SELECT failing_since FROM sources").fetchone()[0] == first

    _age_failure(store, hours_down=30, hours_since_attempt=7)
    monkeypatch.setattr(
        "signalsage.digest.pipeline.collect_source", AsyncMock(return_value=([ARTICLE], None))
    )
    pipeline._source_cache.clear()
    await pipeline.collect(TOPIC)
    with store.connect() as db:
        assert db.execute("SELECT failing_since FROM sources").fetchone()[0] is None
    assert store.source_backoff(TOPIC["name"], SOURCE["url"], 6) == 0
    assert store.source_backoff(TOPIC["name"], SOURCE["url"], 0) == 0  # 0 turns it off


async def test_successful_empty_feed_is_not_a_source_error(tmp_path, monkeypatch):
    pipeline, _ = make_pipeline(tmp_path)
    monkeypatch.setattr(
        "signalsage.digest.pipeline.collect_source", AsyncMock(return_value=([], None))
    )
    await pipeline.collect(TOPIC)
    assert pipeline.store.checkpoint(TOPIC["name"], SOURCE["url"])
    assert pipeline.store.status()["source_errors"] == 0


async def test_restart_collects_delayed_publication_without_short_lookback(tmp_path, monkeypatch):
    pipeline, _ = make_pipeline(tmp_path)
    ingest(pipeline)
    restarted, _ = make_pipeline(tmp_path)
    late = {**ARTICLE, "link": "https://source.test/late", "published_ts": time.time() - 10 * 86400}
    monkeypatch.setattr(
        "signalsage.digest.pipeline.collect_source", AsyncMock(return_value=([late], None))
    )
    await restarted.collect({**TOPIC, "lookback": "24h"})
    assert restarted.store.status()["articles"] == 2


async def test_summary_budget_does_not_discard_remaining_articles(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    pipeline.settings["headline_count"] = 0
    for i in range(8):
        ingest(
            pipeline,
            {**ARTICLE, "title": f"CVE-2026-{1000 + i} patch", "link": f"https://source.test/{i}"},
        )
    await pipeline.publish(TOPIC, 3)
    assert len(dest.messages[0][1]["items"]) == 3
    await pipeline.publish(TOPIC, 3)
    assert len(dest.messages[1][1]["items"]) == 3
    assert pipeline.store.status()["articles"] == 8


async def test_shortlisted_cve_enrichment_reuses_existing_ioc_processor(tmp_path):
    provider = SimpleNamespace(
        enabled=True,
        supports=lambda kind: kind == IOCType.CVE,
        lookup=AsyncMock(
            return_value=IntelResult(
                provider="CVE",
                ioc_value="CVE-2026-1234",
                ioc_type=IOCType.CVE,
                summary="CVSS 9.8",
                details={"cvss": 9.8},
            )
        ),
    )
    processor = IOCProcessor([provider])
    pipeline, _ = make_pipeline(tmp_path, processor=processor)
    ingest(pipeline)
    await pipeline.publish(TOPIC, 5)
    sent_article = pipeline.summarizer.summarize_article.call_args.args[0]
    assert sent_article["enrichment"][0]["details"]["cvss"] == 9.8
    # Automatic message enrichment remains available and uses the same cache.
    result = await processor.process("Please check CVE-2026-1234")
    assert result[0][1][0].summary == "CVSS 9.8"
    provider.lookup.assert_awaited_once()


async def test_podcasts_only_transcribed_after_selection(tmp_path, monkeypatch):
    transcriber = AsyncMock()
    pipeline, _ = make_pipeline(tmp_path, transcriber=transcriber)
    transcript = AsyncMock(return_value="A podcast transcript discussing CVE patches.")
    monkeypatch.setattr("signalsage.digest.pipeline._transcribe_audio", transcript)
    ingest(pipeline, {**ARTICLE, "audio_url": "https://source.test/audio.mp3"})
    ingest(
        pipeline,
        {
            **ARTICLE,
            "title": "Cooking podcast",
            "summary": "An episode about food",
            "link": "https://source.test/food",
            "audio_url": "https://source.test/food.mp3",
        },
    )
    await pipeline.publish(TOPIC, 5)
    transcript.assert_awaited_once_with("https://source.test/audio.mp3", transcriber)


async def test_fallback_summary_is_labelled_excerpt(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline)
    await pipeline.publish(TOPIC, 5)
    card = dest.messages[0][1]["items"][0]
    assert card["content_kind"] == "feed excerpt"
    assert card["url"] == ARTICLE["link"]
    assert "CVE" in card["relevance_reason"]


async def test_urgent_delivery_requires_explicit_rule(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline)
    await pipeline.publish(TOPIC, 5, urgent=True)
    assert not dest.messages
    await pipeline.publish({**TOPIC, "alert_keywords": ["patch"]}, 5, urgent=True)
    assert len(dest.messages) == 1


async def test_parallel_publish_does_not_duplicate_model_or_delivery(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline)
    await asyncio.gather(pipeline.publish(TOPIC, 5), pipeline.publish(TOPIC, 5))
    assert len(dest.messages) == 1
    pipeline.summarizer.summarize_article.assert_awaited_once()


async def test_summary_finishing_after_quiet_hours_stays_queued(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline)
    await pipeline.publish(TOPIC, 5, delivery_allowed=lambda: False)
    assert not dest.messages
    assert pipeline.store.status()["pending_deliveries"] == 1
    await pipeline.flush(allowed=lambda: True)
    assert len(dest.messages) == 1


def test_feedback_upsert_is_idempotent_and_persistent(tmp_path):
    pipeline, _ = make_pipeline(tmp_path)
    ingest(pipeline)
    article = pipeline.store.candidates(TOPIC["name"], "x")[0]
    assert pipeline.store.record_feedback(article["id"][:12], "user", True)
    assert pipeline.store.record_feedback(article["id"][:12], "user", True)
    assert ArticleStore(str(tmp_path)).feedback_weights() == {"source.test": 0.25}
    assert pipeline.store.record_feedback(article["id"][:12], "user", False)
    assert pipeline.store.feedback_weights() == {"source.test": -0.25}


def test_reaction_feedback_follows_story_message(tmp_path):
    pipeline, _ = make_pipeline(tmp_path)
    ingest(pipeline)
    article = pipeline.store.candidates(TOPIC["name"], "x")[0]
    pipeline.store.record_message("slack", "C1:1.2", article["id"])
    assert not pipeline.store.react_feedback("slack", "C1:9.9", "user", True)
    assert pipeline.store.react_feedback("slack", "C1:1.2", "user", True)
    assert pipeline.store.feedback_weights() == {"source.test": 0.25}
    assert pipeline.store.react_feedback("slack", "C1:1.2", "user", False)
    assert pipeline.store.feedback_weights() == {"source.test": -0.25}
    # Removing the stale 👍 keeps the current 👎; removing the 👎 clears the vote.
    pipeline.store.react_feedback("slack", "C1:1.2", "user", True, removed=True)
    assert pipeline.store.feedback_weights() == {"source.test": -0.25}
    pipeline.store.react_feedback("slack", "C1:1.2", "user", False, removed=True)
    assert pipeline.store.feedback_weights() == {}


async def test_one_combined_post_with_headline_only_extras(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    for i in range(6):
        ingest(
            pipeline,
            {**ARTICLE, "title": f"CVE-2026-{1000 + i} patch", "link": f"https://source.test/{i}"},
        )
    await pipeline.publish(TOPIC, 2)
    assert len(dest.messages) == 1  # every story rides in one post
    _, summary, _, meta = dest.messages[0]
    assert meta["combined"] and len(meta["articles"]) == 2
    assert len(summary["items"]) == 2
    assert len(summary["more"]) == 4  # headline-only, no model call
    assert pipeline.summarizer.summarize_article.await_count == 2
    first_items = {i["headline"] for i in summary["items"]}
    first_more = {i["headline"] for i in summary["more"]}

    # Headline-only stories stay candidates: the next run summarizes two of
    # them, and never shows a story as a headline link twice.
    await pipeline.publish(TOPIC, 2)
    assert len(dest.messages) == 2
    _, second, _, _ = dest.messages[1]
    second_items = {i["headline"] for i in second["items"]}
    assert len(second_items) == 2 and second_items <= first_more
    assert not second_items & first_items
    assert {i["earlier"] for i in summary["items"]} == {""}  # first run: on time
    assert {i["earlier"] for i in second["items"]} == {"earlier headline"}
    assert second["more"] == []  # the other two were already headline links

    await pipeline.publish(TOPIC, 2)
    _, third, _, _ = dest.messages[2]
    assert {i["headline"] for i in third["items"]} == first_more - second_items

    await pipeline.publish(TOPIC, 2)
    assert len(dest.messages) == 3  # all six summarized; nothing left


@pytest.mark.parametrize("where", ["topic", "global"])
async def test_individual_post_mode_sends_one_post_per_story(tmp_path, where):
    pipeline, dest = make_pipeline(tmp_path)
    topic = TOPIC
    if where == "topic":
        topic = {**TOPIC, "post_mode": "individual"}
    else:
        pipeline.settings["post_mode"] = "individual"
    for i in range(5):
        ingest(
            pipeline,
            {**ARTICLE, "title": f"CVE-2026-{1000 + i} patch", "link": f"https://source.test/{i}"},
        )
    await pipeline.publish(topic, 2)
    assert len(dest.messages) == 2  # one post per story
    for _, summary, _, meta in dest.messages:
        assert meta["single"] and len(meta["articles"]) == 1
        assert len(summary["items"]) == 1
    # Headline-only extras ride on the last post only.
    assert dest.messages[0][1]["more"] == []
    assert len(dest.messages[1][1]["more"]) == 3
    assert len({m[3]["articles"][0] for m in dest.messages}) == 2
    shown_as_headline = {i["headline"] for i in dest.messages[1][1]["more"]}
    await pipeline.publish(topic, 2)
    # Headline links stay candidates: the next run summarizes two of them.
    assert len(dest.messages) == 4
    later = {m[1]["items"][0]["headline"] for m in dest.messages[2:]}
    assert later <= shown_as_headline
    assert dest.messages[3][1]["more"] == []  # not a headline link twice


async def test_stored_titles_with_markup_are_cleaned_in_the_post(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline, {**ARTICLE, "title": 'CVE-2026-1000 <span class="x">patch</span>'})
    ingest(
        pipeline,
        {**ARTICLE, "title": "CVE-2026-1001\n\t\tpatch", "link": "https://source.test/2"},
    )
    await pipeline.publish(TOPIC, 1)
    _, summary, _, _ = dest.messages[0]
    headlines = [i["headline"] for i in summary["items"] + summary["more"]]
    assert sorted(headlines) == ["CVE-2026-1000 patch", "CVE-2026-1001 patch"]


async def test_urgent_alert_has_no_headline_extras(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    topic = {**TOPIC, "alert_keywords": ["patch"]}
    for i in range(3):
        ingest(
            pipeline,
            {**ARTICLE, "title": f"CVE-2026-{1000 + i} patch", "link": f"https://source.test/{i}"},
        )
    await pipeline.publish(topic, 1, urgent=True)
    assert dest.messages[0][1]["more"] == []


def test_number_reaction_rates_that_story_in_a_combined_post(tmp_path):
    pipeline, _ = make_pipeline(tmp_path)
    ingest(pipeline)
    ingest(pipeline, {**ARTICLE, "title": "Other", "link": "https://other.test/x"})
    first, second = sorted(pipeline.store.candidates(TOPIC["name"], "x"), key=lambda a: a["link"])
    meta = {"combined": True, "articles": [first["id"], second["id"]]}
    pipeline._record_message("slack", "C1:1.2", meta, 0)
    assert not pipeline.store.react_feedback("slack", "C1:1.2", "user", True, position=3)
    assert pipeline.store.react_feedback("slack", "C1:1.2", "user", True, position=2)
    host = "source.test" if second["link"].startswith("https://source") else "other.test"
    assert pipeline.store.feedback_weights() == {host: 0.25}
    pipeline.store.react_feedback("slack", "C1:1.2", "user", True, removed=True, position=2)
    assert pipeline.store.feedback_weights() == {}


def test_pruning_preserves_pending_articles(tmp_path):
    pipeline, _ = make_pipeline(tmp_path)
    ingest(pipeline)
    article = pipeline.store.candidates(TOPIC["name"], "x")[0]
    pipeline.store.enqueue(
        "slack:C123", TOPIC["name"], {"channel": "C123", "summary": "{}", "meta": {}}, [article]
    )
    with pipeline.store.connect() as db:
        db.execute("UPDATE articles SET collected=0")
    pipeline.store.prune(7)
    assert pipeline.store.status()["articles"] == 1


def test_pruning_removes_stale_discovered_articles(tmp_path):
    pipeline, _ = make_pipeline(tmp_path)
    ingest(pipeline)
    with pipeline.store.connect() as db:
        db.execute("UPDATE articles SET collected=0")
    pipeline.store.prune(7)
    assert pipeline.store.status()["articles"] == 0


def test_acknowledgement_survives_restart(tmp_path):
    pipeline, _ = make_pipeline(tmp_path)
    ingest(pipeline)
    article = pipeline.store.candidates(TOPIC["name"], "x")[0]
    key = pipeline.store.enqueue(
        "slack:C123", TOPIC["name"], {"summary": "{}", "meta": {}, "channel": "C123"}, [article]
    )
    pipeline.store.acknowledge(key, 2)
    pipeline.store.failed(key, RuntimeError("offline"))
    row = ArticleStore(str(tmp_path)).pending(force=True)[0]
    assert row["offset"] == 2
    assert row["next_attempt"] > time.time()


async def test_bootstrap_exclusion_survives_later_polls_and_restart(tmp_path, monkeypatch):
    old = {**ARTICLE, "published_ts": time.time() - 60 * 86400}
    monkeypatch.setattr(
        "signalsage.digest.pipeline.collect_source", AsyncMock(return_value=([old], None))
    )
    pipeline, _ = make_pipeline(tmp_path)
    await pipeline.collect(TOPIC)
    assert pipeline.store.status()["articles"] == 0
    restarted, _ = make_pipeline(tmp_path)
    await restarted.collect(TOPIC)
    assert restarted.store.status()["articles"] == 0


def test_pruned_completed_article_is_not_reimported(tmp_path):
    pipeline, _ = make_pipeline(tmp_path)
    ingest(pipeline)
    article = pipeline.store.candidates(TOPIC["name"], "x")[0]
    pipeline.store.decision(TOPIC["name"], article["id"], "x", "rejected", 0, [])
    with pipeline.store.connect() as db:
        db.execute("UPDATE articles SET collected=0")
    pipeline.store.prune(7)
    assert pipeline.store.status()["articles"] == 0
    assert ingest(pipeline) == 0


async def test_rendered_payload_persists_and_is_used_for_retry(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    dest.digest_payloads = lambda topic, summary, meta: [{"text": "Original rendered payload"}]
    ingest(pipeline)
    dest.error = RuntimeError("offline")
    await pipeline.publish(TOPIC, 5)
    row = pipeline.store.pending(force=True)[0]
    assert json.loads(row["body"])["payloads"] == [{"text": "Original rendered payload"}]
    dest.digest_payloads = lambda *args: [{"text": "New formatter"}]
    dest.error = None
    restarted, _ = make_pipeline(tmp_path, dest)
    await restarted.flush(force=True)
    assert dest.messages[0][3]["_payloads"] == [{"text": "Original rendered payload"}]


async def test_collection_to_validated_summary_to_slack_then_restart(tmp_path, monkeypatch):
    from signalsage.bots.slack import SlackBot
    from signalsage.digest.summarizer import DigestSummarizer

    monkeypatch.setattr(
        "signalsage.digest.pipeline.collect_source", AsyncMock(return_value=([ARTICLE], None))
    )
    llm = SimpleNamespace(model="test-model")

    async def complete(**kwargs):
        article = json.loads(kwargs["user"])
        return json.dumps(
            {
                "art_id": article["art_id"],
                "summary": "A patch is available for CVE-2026-1234.",
                "evidence": "A patch is available for CVE-2026-1234.",
            }
        )

    llm.complete = AsyncMock(side_effect=complete)
    slack = SlackBot.__new__(SlackBot)
    slack.cfg = {"digest_channel": "C123"}
    slack.app = SimpleNamespace(
        client=SimpleNamespace(chat_postMessage=AsyncMock(return_value={"ts": "1"}))
    )
    store = ArticleStore(str(tmp_path))
    keywords = WatchKeywords(str(tmp_path))
    keywords.seed_defaults(TOPIC["name"], ["CVE"], [])
    pipeline = DigestPipeline(
        DigestSummarizer(llm),
        [slack.send_digest],
        store,
        keywords,
        settings={"fetch_article_text": False},
    )
    await pipeline.collect(TOPIC)
    await pipeline.publish(TOPIC, 5)
    posted = slack.app.client.chat_postMessage.call_args.kwargs
    assert posted["channel"] == "C123"
    first_story = next(b for b in posted["blocks"] if b["type"] == "section")
    assert ARTICLE["link"] in first_story["text"]["text"]
    assert store.status()["pending_deliveries"] == 0
    restarted = DigestPipeline(
        DigestSummarizer(llm),
        [slack.send_digest],
        ArticleStore(str(tmp_path)),
        keywords,
        settings={"fetch_article_text": False},
    )
    await restarted.collect(TOPIC)
    await restarted.publish(TOPIC, 5)
    slack.app.client.chat_postMessage.assert_awaited_once()
    llm.complete.assert_awaited_once()


def test_atomic_enqueue_rolls_back_on_duplicate_reservation(tmp_path):
    pipeline, _ = make_pipeline(tmp_path)
    ingest(pipeline)
    article = pipeline.store.candidates(TOPIC["name"], "x")[0]
    pipeline.store.enqueue("slack:C123", TOPIC["name"], {}, [article])
    with pytest.raises(Exception):
        pipeline.store.enqueue("slack:C123", TOPIC["name"], {}, [article])
    assert pipeline.store.status()["pending_deliveries"] == 1


def test_headline_link_gives_way_to_a_later_full_post(tmp_path):
    pipeline, _ = make_pipeline(tmp_path)
    ingest(pipeline)
    article = pipeline.store.candidates(TOPIC["name"], "x")[0]
    store = pipeline.store
    store.enqueue("slack:C123", TOPIC["name"], {}, [], [article])
    assert not store.reserved(store.reservations("slack:C123"), article)
    assert store.reserved(store.reservations("slack:C123", include_headlines=True), article)

    store.enqueue("slack:C123", TOPIC["name"], {}, [article])  # now summarized
    assert store.reserved(store.reservations("slack:C123"), article)
    with pytest.raises(Exception):  # but never summarized twice
        store.enqueue("slack:C123", TOPIC["name"], {}, [article])
    # A headline link after a full post changes nothing.
    store.enqueue("slack:C123", TOPIC["name"], {}, [], [article])
    assert store.reserved(store.reservations("slack:C123"), article)


async def test_stale_backlog_is_never_posted(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    old = time.time() - 30 * 86400
    ingest(pipeline, {**ARTICLE, "published_ts": old})
    await pipeline.publish(TOPIC, 5)
    assert dest.messages == []
    pipeline.summarizer.summarize_article.assert_not_awaited()


def test_superseded_page_versions_are_pruned_early(tmp_path):
    store = ArticleStore(str(tmp_path))
    for n in range(3):
        store.ingest("Solar", SOURCE, [{**ARTICLE, "summary": f"Solar flux reading {n}"}])
    with store.connect() as db:
        db.execute("UPDATE articles SET collected=collected-3*86400")
        db.execute(
            "UPDATE articles SET collected=? WHERE rowid=(SELECT MAX(rowid) FROM articles)",
            (time.time(),),
        )
    store.prune(retention_days=90)
    remaining = store.candidates("Solar", "profile")
    assert len(remaining) == 1 and remaining[0]["summary"] == "Solar flux reading 2"
    with store.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 1


async def test_digest_does_not_wait_for_running_background_collection(tmp_path):
    pipeline, _ = make_pipeline(tmp_path)
    pipeline.collect = AsyncMock(return_value=1)
    async with pipeline._collection_lock:
        assert await pipeline.collect_if_idle(TOPIC) == 0
        pipeline.collect.assert_not_awaited()
    assert await pipeline.collect_if_idle(TOPIC) == 1


async def test_failed_grounding_posts_a_quoted_excerpt_once(tmp_path):
    from signalsage.digest.summarizer import SummaryValidationError

    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline)
    pipeline.summarizer.summarize_article.side_effect = SummaryValidationError("bad evidence")
    await pipeline.publish(TOPIC, 5)
    card = dest.messages[0][1]["items"][0]
    assert card["summary"].startswith("A patch is available for CVE-2026-1234.")
    assert card["content_kind"] == "quoted excerpt of feed excerpt"
    # The fallback is cached: later runs never pay for the same failing call.
    await pipeline.publish({**TOPIC, "digest_channel": "C999"}, 5)
    assert pipeline.summarizer.summarize_article.await_count == 1


def test_store_commits_without_fsync(tmp_path):
    store = ArticleStore(str(tmp_path))
    with store.connect() as db:
        assert db.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL


async def test_edited_reddit_post_is_not_reposted(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    post = {**ARTICLE, "link": "https://www.reddit.com/r/netsec/comments/abc/cve_2026_1234/"}
    ingest(pipeline, post)
    await pipeline.publish(TOPIC, 5)
    ingest(pipeline, {**post, "summary": post["summary"] + " EDIT: typo fixed."})
    await pipeline.publish(TOPIC, 5)
    assert len(dest.messages) == 1  # an edit is not news; a news-site update still is


def test_profile_ranks_but_never_empties_a_keywordless_topic():
    from signalsage.digest.ranking import score_article

    profile = {"topics": {"local LLM": 3}, "products": ["Linux"]}
    plain = {"title": "Solar flux 150, K-index 2", "summary": "Bands open on 10m."}
    match = {"title": "Linux kernel patch", "summary": ""}
    assert score_article(plain, profile, [], [], open_topic=True)[0] == 3.0
    assert score_article(match, profile, [], [], open_topic=True)[0] > 3.0
    # A topic with its own keywords still requires a match.
    assert score_article(plain, profile, ["CVE"], [])[0] == 0


async def test_voting_does_not_invalidate_cached_rejections(tmp_path):
    pipeline, _ = make_pipeline(tmp_path)
    pipeline.profile = {"geography": ["Linux"]}  # score 2.0 < 2.5 -> goes to judge_relevance
    pipeline.summarizer.judge_relevance = AsyncMock(return_value=(False, "Off topic"))
    ingest(
        pipeline,
        {
            "title": "Minor Linux update",
            "summary": "Nothing urgent.",
            "link": "https://source.test/linux",
            "published_ts": None,
        },
    )
    ingest(
        pipeline,
        {**ARTICLE, "title": "CVE-2026-1234 urgent patch", "link": "https://source.test/r2"},
    )
    await pipeline.publish(TOPIC, 5)
    first_calls = pipeline.summarizer.judge_relevance.await_count
    assert first_calls == 1
    # Vote on delivered story r2 -> must NOT re-judge rejected story
    delivered_id = pipeline.store.latest_topic_story(TOPIC["name"], 1)
    assert delivered_id is not None
    pipeline.store.record_feedback(delivered_id, "user", True)
    await pipeline.publish(TOPIC, 5)
    assert pipeline.summarizer.judge_relevance.await_count == first_calls


async def test_semantic_feedback_and_subreddit_weights(tmp_path):
    from signalsage.digest.ranking import (
        score_article,
        semantic_feedback_bonus,
        source_feedback_key,
    )

    assert source_feedback_key("https://www.reddit.com/r/LocalLLaMA/comments/abc/hi/") == (
        "reddit.com/r/localllama"
    )
    assert source_feedback_key("https://krebsonsecurity.com/2026/01/post/") == "krebsonsecurity.com"

    # Typical story-to-story similarity (~0.80) earns nothing.
    assert semantic_feedback_bonus([1.0, 0.0, 0.0], [[0.8, 0.6, 0.0]], []) == (0.0, None)
    bonus, reason = semantic_feedback_bonus([1.0, 0.0, 0.0], [[0.94, 0.341, 0.0]], [])
    assert bonus == 1.5 and reason is not None
    score, reasons, veto = score_article(
        {"title": "Unmatched headline", "summary": "No keywords"},
        {},
        ["CVE"],
        [],
        semantic_bonus=bonus,
        semantic_reason=reason,
    )
    assert not veto and score == bonus and reason in reasons


async def test_cross_source_cve_and_embedding_clustering_with_diversity_cap(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    pipeline.summarizer.embedding_key = "fake/3"
    pipeline.settings["headline_count"] = 0
    pipeline.settings["max_per_source"] = 1

    src_a = {"name": "Outlet A", "url": "https://a.test/feed"}
    src_b = {"name": "Outlet B", "url": "https://b.test/feed"}
    src_c = {"name": "Outlet C", "url": "https://c.test/feed"}
    pipeline.store.ingest(
        TOPIC["name"],
        src_a,
        [
            {
                "title": "CVE-2026-9999 zero-day in RouterOS",
                "summary": "Details A.",
                "link": "https://a.test/1",
                "published_ts": None,
            },
            {
                "title": "CVE-2026-1111 bug in Tool",
                "summary": "Bug 1.",
                "link": "https://a.test/2",
                "published_ts": None,
            },
            {
                "title": "CVE-2026-2222 bug in App",
                "summary": "Bug 2.",
                "link": "https://a.test/3",
                "published_ts": None,
            },
        ],
    )
    pipeline.store.ingest(
        TOPIC["name"],
        src_b,
        [
            {
                "title": "Attackers exploit CVE-2026-9999 flaw",
                "summary": "Completely different phrasing B.",
                "link": "https://b.test/1",
                "published_ts": None,
            },
        ],
    )
    pipeline.store.ingest(
        TOPIC["name"],
        src_c,
        [
            {
                "title": "CVE-2026-3333 advisory",
                "summary": "Advisory C.",
                "link": "https://c.test/1",
                "published_ts": None,
            },
        ],
    )
    await pipeline.publish(TOPIC, 3)
    items = dest.messages[0][1]["items"]
    assert len(items) == 3
    # CVE-2026-9999 collapsed across Outlet A and Outlet B, carrying other_sources
    cve9999 = [i for i in items if "9999" in i["headline"]]
    assert len(cve9999) == 1
    assert cve9999[0]["other_sources"] == ["Outlet B"] or cve9999[0]["other_sources"] == [
        "Outlet A"
    ]
    # Outlet C should be included before Outlet A's extra stories due to max_per_source=1
    assert any("3333" in i["headline"] for i in items)


async def test_call_budget_persists_across_restarts(tmp_path):
    store = ArticleStore(str(tmp_path))
    keywords = WatchKeywords(str(tmp_path))
    settings = {"fetch_article_text": False, "routing": {"max_ai_calls_per_day": 5}}
    pipeline = DigestPipeline(
        SimpleNamespace(cache_key="k"), [], store, keywords, settings=settings
    )
    pipeline._route_budget.spend(2)
    assert pipeline._route_budget.available() == 3

    restarted = DigestPipeline(
        SimpleNamespace(cache_key="k"), [], ArticleStore(str(tmp_path)), keywords, settings=settings
    )
    assert restarted._route_budget.used() == 2
    assert restarted._route_budget.available() == 3


async def test_conditional_get_304_keeps_checkpoint_without_reingest(tmp_path, monkeypatch):
    pipeline, _ = make_pipeline(tmp_path)

    async def fake_cond(url, timeout, etag=None, last_modified=None):
        if etag == '"v1"':
            return "", "", url, '"v1"', None, True
        return (
            '<rss version="2.0"><channel><item><title>CVE-2026-1</title>'
            "<link>https://source.test/1</link><description>Body</description>"
            "</item></channel></rss>",
            "application/rss+xml",
            url,
            '"v1"',
            "Wed, 09 Dec 2026 00:00:00 GMT",
            False,
        )

    monkeypatch.setattr("signalsage.digest.collection._fetch_raw_conditional", fake_cond)
    assert await pipeline.collect(TOPIC) == 1
    assert pipeline.store.source_validators(TOPIC["name"], SOURCE["url"])["etag"] == '"v1"'
    # Second poll returns 304 Not Modified -> 0 added, no error
    assert await pipeline.collect(TOPIC) == 0
    assert pipeline.store.status()["source_errors"] == 0


async def test_scheduler_collects_when_summarizer_is_none(tmp_path):
    from signalsage.scheduler import DigestScheduler

    scheduler = DigestScheduler(None, {"topics": [TOPIC]}, [], data_dir=str(tmp_path))
    scheduler.pipeline.collect = AsyncMock(return_value=1)
    await scheduler._collect_all()
    scheduler.pipeline.collect.assert_awaited_once()
    progress = AsyncMock()
    await scheduler._run_topic(TOPIC, progress=progress)
    progress.assert_awaited_once()
    assert "no LLM configured" in progress.call_args.args[0]


async def test_story_judged_relevant_but_past_the_cut_posts_later_without_rejudging(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    pipeline.profile = {"geography": ["Linux"]}  # score 2.0 < 2.5 -> goes to judge_relevance
    topic = {**TOPIC, "headline_count": 0}
    for n in (1, 2):
        ingest(
            pipeline,
            {
                "title": f"Linux kernel update {n}",
                "summary": f"Linux release {n} notes.",
                "link": f"https://source.test/linux{n}",
                "published_ts": None,
            },
        )
    await pipeline.publish(topic, 1)
    assert pipeline.summarizer.judge_relevance.await_count == 2  # the window is top_n * 2
    assert len(dest.messages) == 1

    await pipeline.publish(topic, 1)
    # The leftover posts on the next run on its remembered verdict.
    assert pipeline.summarizer.judge_relevance.await_count == 2
    assert len(dest.messages) == 2
    posted = [m[1]["items"][0]["headline"] for m in dest.messages]
    assert sorted(posted) == ["Linux kernel update 1", "Linux kernel update 2"]


def test_ranking_lets_leftovers_fade_against_fresh_stories():
    from signalsage.digest.stages import rank_key

    now = 1_000_000_000.0
    run = SimpleNamespace(topic={}, pipeline=SimpleNamespace(settings={}))
    fresh = {"relevance_score": 4.0, "published_ts": now - 3600}
    yesterday = {"relevance_score": 4.3, "published_ts": now - 86400}
    last_week = {"relevance_score": 6.0, "published_ts": now - 6 * 86400}
    order = sorted([last_week, yesterday, fresh], key=rank_key(run, now), reverse=True)
    assert order == [fresh, yesterday, last_week]

    run.topic["age_penalty_per_day"] = 0  # off: score alone, as before
    order = sorted([last_week, yesterday, fresh], key=rank_key(run, now), reverse=True)
    assert order == [last_week, yesterday, fresh]


async def test_story_posted_days_after_it_appeared_says_how_old(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    ingest(pipeline, {**ARTICLE, "published_ts": time.time() - 2.5 * 86400})
    await pipeline.publish(TOPIC, 5)
    assert dest.messages[0][1]["items"][0]["earlier"] == "2 days old"


async def test_scans_leave_out_stored_text_and_prepare_loads_it(tmp_path):
    pipeline, _ = make_pipeline(tmp_path)
    ingest(pipeline)
    [article] = pipeline.store.candidates(TOPIC["name"], "profile")
    pipeline.store.cache_content(article["id"], "Full article text.", "article", [])
    [scanned] = pipeline.store.candidates(TOPIC["name"], "profile")
    assert scanned["body"] is None and scanned["_body_stored"]
    prepared = await pipeline.prepare(scanned)
    assert prepared["body"] == "Full article text." and prepared["body_kind"] == "article"
    assert "_body_stored" not in prepared


async def test_selective_can_post_nothing_for_single_match_or_open_topic(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    pipeline.settings["selective"] = True
    pipeline.summarizer.judge_relevance = AsyncMock(return_value=(False, "Routine filler"))

    ingest(pipeline)  # single headline keyword match (score 3.0 < selective auto bar 5.5)
    await pipeline.publish(TOPIC, 3)
    assert dest.messages == []
    assert pipeline.summarizer.judge_relevance.await_count == 1
    assert pipeline.summarizer.judge_relevance.call_args.args[1]["selective"] is True
    assert pipeline.summarizer.judge_relevance.call_args.args[1]["min_importance"] == 4

    pipeline.summarizer.judge_relevance.reset_mock()
    open_topic = {"name": "World News", "sources": [SOURCE], "min_importance": 5}
    ingest(
        pipeline,
        {
            "title": "Local council meets Tuesday",
            "summary": "Routine meeting.",
            "link": "https://source.test/open",
            "published_ts": None,
        },
        topic=open_topic,
    )
    await pipeline.publish(open_topic, 3)
    assert dest.messages == []
    assert pipeline.summarizer.judge_relevance.await_count == 1
    assert pipeline.summarizer.judge_relevance.call_args.args[1]["min_importance"] == 5


async def test_selective_applies_age_decay_to_thresholds_and_skips_stale(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    pipeline.settings.update({"selective": True, "age_penalty_per_day": 1.5})
    topic = {"name": "Cyber", "keywords": ["CVE", "ransomware"], "sources": [SOURCE]}
    pipeline.keywords.seed_defaults(topic["name"], ["CVE", "ransomware"], [])
    now = time.time()

    # Raw score 6.0 (two headline keywords): 5 days old -> effective -1.5 (<= 0, dropped without LLM).
    ingest(
        pipeline,
        {
            "title": "CVE-2026-0001 ransomware old news",
            "summary": "Old CVE ransomware report.",
            "link": "https://source.test/old",
            "published_ts": now - 5 * 86400,
        },
        topic=topic,
    )
    # Raw score 6.0: 1 day old -> effective 4.5 (< 5.5 auto bar, sent to Gemini judge).
    ingest(
        pipeline,
        {
            "title": "CVE-2026-0002 ransomware update",
            "summary": "Recent CVE ransomware report.",
            "link": "https://source.test/recent",
            "published_ts": now - 1 * 86400,
        },
        topic=topic,
    )

    await pipeline.publish(topic, 3)
    assert pipeline.summarizer.judge_relevance.await_count == 1
    assert "0002" in pipeline.summarizer.judge_relevance.call_args.args[0]["title"]
    assert len(dest.messages) == 1
    assert len(dest.messages[0][1]["items"]) == 1


async def test_selective_judges_high_score_routed_and_gates_headlines(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    pipeline.settings.update({"selective": True, "headline_count": 3})
    topic = {
        "name": "Cyber",
        "keywords": ["CVE", "ransomware"],
        "sources": [SOURCE],
        "max_article_age_days": 1.5,
    }
    pipeline.keywords.seed_defaults(topic["name"], ["CVE", "ransomware"], [])
    now = time.time()

    # Three high-scoring stories (6.0 each) + one 3-day-old story filtered out by topic max_article_age_days.
    for i in (1, 2, 3):
        ingest(
            pipeline,
            {
                "title": f"CVE-2026-999{i} ransomware campaign",
                "summary": f"Major CVE and ransomware wave {i}.",
                "link": f"https://source.test/strong{i}",
                "published_ts": now - i * 3600,
            },
            topic=topic,
        )
    ingest(
        pipeline,
        {
            "title": "CVE-2026-0000 ransomware old campaign",
            "summary": "Three days old.",
            "link": "https://source.test/too-old",
            "published_ts": now - 3 * 86400,
        },
        topic=topic,
    )

    # Approve the 2 stories inside window (top_n=1 -> window=2): #1 is summarized,
    # #2 rides as the only Also headline, and #3 outside window is NOT pulled into Also.
    await pipeline.publish(topic, 1)
    assert pipeline.summarizer.judge_relevance.await_count == 2
    assert len(dest.messages) == 1
    _, summary, _, _ = dest.messages[0]
    assert len(summary["items"]) == 1
    assert len(summary["more"]) == 1
    assert "9993" not in summary["more"][0]["headline"]
    assert "0000" not in summary["more"][0]["headline"]

    # Routed stories also go through the selective Gemini cut (not auto-passed).
    pipeline.summarizer.judge_relevance = AsyncMock(return_value=(False, "Off-topic"))
    routed_topic = {"name": "World News", "sources": [SOURCE], "max_article_age_days": 1.5}
    ingest(
        pipeline,
        {
            "title": "Black holes merging in distant galaxy",
            "summary": "NASA study.",
            "link": "https://source.test/blackhole",
            "published_ts": now - 1800,
        },
        topic=routed_topic,
    )
    art_id = pipeline.store.candidates(routed_topic["name"], "p")[0]["id"]
    with pipeline.store.connect() as db:
        db.execute(
            "UPDATE topic_articles SET routed='AI: Astronomy' WHERE topic=? AND article=?",
            (routed_topic["name"], art_id),
        )
    await pipeline.publish(routed_topic, 3)
    assert pipeline.summarizer.judge_relevance.await_count == 1
    assert len(dest.messages) == 1  # rejected -> nothing posted

    # Watch/facts topics still bypass selective Gemini checks.
    pipeline.summarizer.judge_relevance.reset_mock()
    watch_topic = {
        "name": "Leaks",
        "sources": [SOURCE],
        "watch_mode": True,
        "summarize": "facts",
    }
    ingest(
        pipeline,
        {
            "title": "Example Corp listed",
            "summary": "Leak listing for example.test",
            "link": "https://source.test/leak",
            "facts": {"domain": "example.test", "country": "AU"},
        },
        topic=watch_topic,
    )
    await pipeline.publish(watch_topic, 3)
    assert pipeline.summarizer.judge_relevance.await_count == 0


async def test_selective_caps_window_at_llm_batch_size(tmp_path):
    pipeline, dest = make_pipeline(tmp_path)
    pipeline.settings.update(
        {"selective": True, "llm_batch_size": 8, "max_per_source": 0, "post_mode": "individual"}
    )
    for i in range(12):
        ingest(
            pipeline,
            {
                "title": f"CVE-2026-{2000 + i} critical flaw {'token' * (i + 1)}",
                "summary": f"Details for CVE-2026-{2000 + i}.",
                "link": f"https://source.test/cap-{i}",
                "published_ts": None,
            },
        )
    await pipeline.publish(TOPIC, 8)
    assert pipeline.summarizer.judge_relevance.await_count == 8
    assert len(dest.messages) == 8
    assert all(meta["single"] for _, _, _, meta in dest.messages)
